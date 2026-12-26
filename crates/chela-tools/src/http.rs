//! chela#290: the `http_fetch` tool — a minimal HTTP GET, deliberately kept
//! inside the DESIGN.md "minimal HTTP GET tool" carve-out from the MCP-only
//! list. No search, no POST, no auth headers, no cookies.
//!
//! The security spine of this module is SSRF/egress control
//! ([`validate_url`]): non-http(s) schemes are rejected, and loopback /
//! link-local / private-range destinations are refused unless the OPERATOR set
//! `allow_private_fetch` in config or `CHELA_ALLOW_PRIVATE_FETCH=1` in the
//! environment. That flag is deliberately absent from the tool's input schema —
//! a model must not be able to vote itself past the egress policy.
//!
//! Redirects are re-validated per hop: the destination of every redirect is
//! checked by the same [`validate_url`] before it is followed, so an
//! attacker-controlled public host cannot bounce the fetch onto an internal
//! address. The response is read as a STREAM with a byte cap, never buffered in
//! full — a 10 GB body cannot occupy more than `max_bytes` of memory.

use serde::{Deserialize, Serialize};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use futures_util::StreamExt;

/// Default response-body ceiling: 100 KB. Model-facing, not a DoS guard; the
/// tool-result renderer's char budget applies on top of this.
const DEFAULT_MAX_BYTES: usize = 100_000;
/// Hard ceiling a caller can raise `max_bytes` to: 1 MB.
const HARD_MAX_BYTES: usize = 1_000_000;
const REQUEST_TIMEOUT_SECS: u64 = 30;
/// chela#290 R3: at most 3 redirects, every hop re-validated.
const MAX_REDIRECTS: usize = 3;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpFetchInput {
    pub url: String,
    /// Optional per-call byte ceiling, clamped to [`HARD_MAX_BYTES`].
    pub max_bytes: Option<usize>,
    /// chela#609: skip HAL headless scrape, plain HTTP GET only.
    pub prefer_raw: Option<bool>,
    // NOTE (chela#290 R3): `allow_private` is intentionally NOT a field. It is
    // operator-controlled via ChelaConfig.allow_private_fetch /
    // CHELA_ALLOW_PRIVATE_FETCH=1 and threaded in by the executor; a model-side
    // flag would let the model bypass the SSRF policy on a whim.
}

#[derive(Debug, Serialize)]
pub struct HttpFetchOutput {
    pub status: u16,
    pub content: String,
    pub content_type: String,
    pub truncated: bool,
    pub bytes_read: usize,
    /// Cycle 2: the body was not valid UTF-8 and was lossily decoded — the
    /// content contains U+FFFD replacements and is not the literal bytes.
    pub had_invalid_utf8: bool,
    /// chela#609: "get" | "hal+get" | "hal" — which path produced this result.
    pub source: String,
}

/// chela#290 R2/R3: the SSRF/egress policy gate.
///
/// Rejects non-http(s) schemes outright, and — unless `allow_private` is set by
/// the operator — resolves the host and refuses loopback, link-local, private
/// RFC-1918, and unspecified addresses. Both the literal host (when it IS an
/// IP) and every DNS-resolved address are checked, so a hostname that resolves
/// to an internal IP is caught the same as a literal one.
fn validate_url_and_pin(url_str: &str, allow_private: bool) -> io::Result<Option<SocketAddr>> {
    let parsed = url::Url::parse(url_str).map_err(|error| {
        io::Error::new(io::ErrorKind::InvalidInput, format!("invalid URL: {error}"))
    })?;

    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("scheme '{other}' not allowed; only http/https"),
            ));
        }
    }

    if allow_private {
        // Operator opted out of the policy the pin exists to enforce.
        return Ok(None);
    }

    // `Url::host()` (NOT `host_str()`): a bracketed IPv6 literal comes back
    // from `host_str()` as "[::1]", which `IpAddr::parse` rejects — so a
    // literal-address check done on `host_str()` silently skips every IPv6
    // literal. `Host` hands back the parsed address directly, and only a
    // Domain arm needs DNS resolution at all.
    //
    // PR #299 cycle 2 (critical — DNS rebinding): the VALIDATED address is
    // RETURNED so the connection can pin it via `ClientBuilder::resolve`.
    // Checking one resolution and letting reqwest re-resolve at connect time
    // is the hole: a short-TTL record answers the check with a public IP and
    // the connection with 169.254.169.254.
    let port = parsed.port_or_known_default().unwrap_or(80);
    let pin = match parsed.host() {
        Some(url::Host::Ipv4(ip)) => {
            reject_private_ip(IpAddr::V4(ip))?;
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        Some(url::Host::Ipv6(ip)) => {
            reject_private_ip(IpAddr::V6(ip))?;
            Some(SocketAddr::new(IpAddr::V6(ip), port))
        }
        Some(url::Host::Domain(domain)) => {
            let addrs =
                std::net::ToSocketAddrs::to_socket_addrs(&(domain, port)).map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "cannot resolve {domain} to check egress policy — refusing \
                             (fail-closed): {error}"
                        ),
                    )
                })?;
            // EVERY resolved address must pass the gate; the connection pins
            // the FIRST, which is by construction among the validated set.
            let mut pinned: Option<SocketAddr> = None;
            for addr in addrs {
                reject_private_ip(addr.ip())?;
                if pinned.is_none() {
                    pinned = Some(addr);
                }
            }
            // R4: zero addresses from a successful resolve is fail-open — no pin applied,
            // reqwest resolves independently. Fail closed instead.
            pinned.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{domain} resolved to zero addresses — refusing (fail-closed)"),
                )
            })?;
            pinned
        }
        None => None,
    };
    Ok(pin)
}

/// Bare gate for tests asserting accept/reject. The connection path uses
/// [`validate_url_and_pin`] so the checked IP is the connected IP.
#[cfg(test)]
fn validate_url(url_str: &str, allow_private: bool) -> io::Result<()> {
    validate_url_and_pin(url_str, allow_private).map(|_| ())
}

/// Refuse one address when it is loopback, private, link-local, or unspecified.
///
/// V6 needs more than `is_loopback()/is_unspecified()`, and each gap below was
/// a review finding (PR #299 round 1) rather than a hypothetical:
/// - IPv4-mapped (`::ffff:10.0.0.1`) parses as Ipv6 and passes both std checks,
///   but `to_ipv4()` is RFC-1918 — mapped addresses are routed as v4, so they
///   are classified through the v4 rules.
/// - Link-local `fe80::/10` is the v6 counterpart of the blocked 169.254/16.
/// - Unique-local `fc00::/7` is the v6 counterpart of RFC-1918.
fn reject_private_ip(ip: IpAddr) -> io::Result<()> {
    let blocked = match ip {
        IpAddr::V4(v4) => private_v4(v4),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                // fe80::/10 link-local and fc00::/7 unique-local, by prefix.
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                // IPv4-mapped/compatible: classify through the v4 rules.
                || v6.to_ipv4().is_some_and(private_v4)
        }
    };
    if blocked {
        // Cycle 2: the resolved ADDRESS is not echoed back — the model does not
        // need it to retry, and it discloses internal network topology.
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "private/loopback address blocked; set allow_private_fetch in config \
             (operator-only) to override",
        ));
    }
    Ok(())
}

/// Map a reqwest error onto a std ErrorKind without flattening (cycle 2):
/// timeouts stay timeouts, TLS stays "other" with its text, connects stay
/// connection-class. Callers (and tests) can branch on the real class.
fn reqwest_error_kind(error: &reqwest::Error) -> io::ErrorKind {
    if error.is_timeout() {
        io::ErrorKind::TimedOut
    } else if error.is_connect() {
        io::ErrorKind::ConnectionRefused
    } else {
        io::ErrorKind::Other
    }
}

/// chela#452: `error` with its cause chain (`: ` joined, bounded), so a refused connection, a
/// DNS failure or a body cut mid-stream says why instead of only "error sending request".
/// A send error goes through `render_send_error` (the TLS-aware rendering the provider path
/// uses); every other reqwest error (body, decode) gets the plain chain. Nothing is added
/// beyond what `error.to_string()` and its `source()` nodes already say: no headers, no
/// request body, no environment.
fn render_cause(error: &reqwest::Error) -> String {
    if error.is_request() {
        return chela_rpc::tls::render_send_error(error);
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

/// The v4 rule as one predicate, so the mapped-v6 path applies the SAME rules.
fn private_v4(v4: std::net::Ipv4Addr) -> bool {
    let octets = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        // Round 3: CGNAT 100.64.0.0/10 (RFC 6598) — carrier-grade NAT space
        // used inside provider networks; not `is_private()` but just as much
        // "someone else's internal network" from an egress-policy standpoint.
        || (octets[0] == 100 && (octets[1] & 0xC0) == 64)
}

/// chela#290: entry point. `allow_private` is supplied by the executor from
/// operator config — never by the model.
pub fn http_fetch(input: HttpFetchInput, allow_private: bool) -> io::Result<HttpFetchOutput> {
    // Resolve + validate ONCE; the returned address is pinned into the client
    // so reqwest never re-resolves at connect time (DNS rebinding, cycle 2).
    let pin = validate_url_and_pin(&input.url, allow_private)?;

    let max_bytes = input
        .max_bytes
        .unwrap_or(DEFAULT_MAX_BYTES)
        .clamp(1, HARD_MAX_BYTES);

    let prefer_raw = input.prefer_raw.unwrap_or(false);
    let key_present = hal_available();
    let hal_guard_ok = if key_present && !prefer_raw {
        validate_url_and_pin(&input.url, false).is_ok()
    } else {
        false
    };
    let userinfo = if key_present && !prefer_raw {
        has_userinfo(&input.url)
    } else {
        false
    };
    let path = decide_path(prefer_raw, key_present, hal_guard_ok, userinfo);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(io::Error::other)?;

    match path {
        FetchPath::GetOnly => {
            runtime.block_on(fetch_async(&input.url, max_bytes, allow_private, pin))
        }
        FetchPath::GetOnlyWithNote(note) => {
            let mut result =
                runtime.block_on(fetch_async(&input.url, max_bytes, allow_private, pin))?;
            result.content.push_str(&format!("\n\n[note: {note}]"));
            Ok(result)
        }
        FetchPath::DualPath => {
            let hal_bytes = max_bytes.min(HAL_MAX_BYTES);
            runtime.block_on(async {
                let (hal, plain) = tokio::join!(
                    scrape_via_hal(HAL_ENDPOINT, &input.url, hal_bytes),
                    fetch_async(&input.url, max_bytes, allow_private, pin),
                );
                combine_results(hal, plain, None)
            })
        }
    }
}

/// Resolve a redirect `Location` (absolute or relative) against the URL that
/// produced it. Pure — no I/O — so the joining rules are unit-testable.
fn resolve_location(base_str: &str, location: &str) -> io::Result<url::Url> {
    let base = url::Url::parse(base_str)
        .map_err(|error| io::Error::other(format!("bad redirect base: {error}")))?;
    base.join(location)
        .map_err(|error| io::Error::other(format!("bad redirect location: {error}")))
}

// ---------- chela#609: HAL headless scrape dual-path ----------

const HAL_ENDPOINT: &str = "https://hal.thaigpt.com/api/scrape/v1/url";
const HAL_TIMEOUT: Duration = Duration::from_secs(90);
const HAL_MAX_BYTES: usize = 256 * 1024;
const HAL_ENVELOPE_MAX: usize = 512 * 1024;

#[derive(Debug)]
struct HalContent {
    title: Option<String>,
    content: String,
    truncated: bool,
}

#[derive(Debug, PartialEq)]
enum FetchPath {
    GetOnly,
    DualPath,
    GetOnlyWithNote(String),
}

fn decide_path(
    prefer_raw: bool,
    key_present: bool,
    hal_guard_ok: bool,
    has_userinfo: bool,
) -> FetchPath {
    if prefer_raw || !key_present {
        return FetchPath::GetOnly;
    }
    if has_userinfo {
        return FetchPath::GetOnlyWithNote("HAL skipped — URL contains credentials".into());
    }
    if !hal_guard_ok {
        return FetchPath::GetOnlyWithNote("HAL skipped — destination not public".into());
    }
    FetchPath::DualPath
}

fn hal_available() -> bool {
    std::env::var("HAL_API_KEY")
        .ok()
        .map(|k| !k.trim().is_empty())
        .unwrap_or(false)
}

fn has_userinfo(url_str: &str) -> bool {
    url::Url::parse(url_str)
        .map(|u| !u.username().is_empty() || u.password().is_some())
        .unwrap_or(false)
}

async fn scrape_via_hal(endpoint: &str, url: &str, max_bytes: usize) -> Result<HalContent, String> {
    let api_key = std::env::var("HAL_API_KEY").map_err(|_| "HAL_API_KEY not set".to_string())?;
    let capped_bytes = max_bytes.min(HAL_MAX_BYTES);
    let client = chela_rpc::tls::client_builder()
        .timeout(HAL_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("HAL client build failed: {e}"))?;
    let resp = client
        .post(endpoint)
        .header("X-API-Key", api_key.trim())
        .json(&serde_json::json!({ "url": url }))
        .send()
        .await
        .map_err(|e| format!("HAL request failed: {}", render_cause(&e)))?;
    if !resp.status().is_success() {
        let status = resp.status().as_u16();
        let body = match read_capped(resp, HAL_ENVELOPE_MAX).await {
            Ok((bytes, _)) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(e) => format!("(could not read error body: {e})"),
        };
        let detail = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v.get("detail").and_then(|d| d.as_str()).map(String::from))
            .unwrap_or_else(|| format!("HTTP {status}"));
        return Err(format!("HAL error: {detail}"));
    }
    let (bytes, envelope_truncated) = read_capped(resp, HAL_ENVELOPE_MAX)
        .await
        .map_err(|e| e.to_string())?; // an `io::Error` from `read_capped`, which keeps the cause
    if envelope_truncated {
        return Err("HAL response exceeds 512KB envelope limit".to_string());
    }
    let text = String::from_utf8_lossy(&bytes);
    let parsed: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("HAL response not valid JSON: {e}"))?;
    let title = parsed
        .get("title")
        .and_then(|t| t.as_str())
        .filter(|t| !t.is_empty())
        .map(String::from);
    let raw_content = match parsed.get("content") {
        Some(c) => c
            .as_str()
            .ok_or_else(|| "HAL 'content' field is not a string".to_string())?,
        None => return Err("HAL response missing 'content' field".into()),
    };
    let content_cap = capped_bytes;
    let (content, truncated) = if raw_content.len() > content_cap {
        let safe_end = raw_content.floor_char_boundary(content_cap);
        (raw_content[..safe_end].to_string(), true)
    } else {
        (raw_content.to_string(), false)
    };
    Ok(HalContent {
        title,
        content,
        truncated,
    })
}

fn combine_results(
    hal: Result<HalContent, String>,
    plain: Result<HttpFetchOutput, io::Error>,
    note: Option<String>,
) -> Result<HttpFetchOutput, io::Error> {
    match (hal, plain) {
        (Ok(hal_content), Ok(mut get_output)) => {
            let hal_text = match &hal_content.title {
                Some(t) => format!("# {t}\n\n{}", hal_content.content),
                None => hal_content.content,
            };
            let mut combined = format!(
                "## HAL Headless Scrape\n\n{hal_text}\n\n## Plain GET\n\n{}",
                get_output.content
            );
            if let Some(n) = note {
                combined.push_str(&format!("\n\n[note: {n}]"));
            }
            get_output.content = combined;
            get_output.source = "hal+get".into();
            get_output.truncated = get_output.truncated || hal_content.truncated;
            Ok(get_output)
        }
        (Ok(hal_content), Err(get_err)) => {
            let hal_text = match &hal_content.title {
                Some(t) => format!("# {t}\n\n{}", hal_content.content),
                None => hal_content.content,
            };
            Ok(HttpFetchOutput {
                status: 0,
                content: format!(
                    "## HAL Headless Scrape\n\n{hal_text}\n\n[note: plain GET failed: {get_err}]"
                ),
                content_type: "text/markdown".into(),
                truncated: hal_content.truncated,
                bytes_read: 0,
                had_invalid_utf8: false,
                source: "hal".into(),
            })
        }
        (Err(hal_err), Ok(mut get_output)) => {
            get_output
                .content
                .push_str(&format!("\n\n[note: HAL failed: {hal_err}]"));
            get_output.source = "get".into();
            Ok(get_output)
        }
        (Err(hal_err), Err(get_err)) => Err(io::Error::other(format!(
            "both paths failed — HAL: {hal_err}; GET: {get_err}"
        ))),
    }
}

/// Streaming response reader with byte cap. Stops reading at `max_bytes`.
/// Deliberately over-reports: a body exactly `max_bytes` with nothing after it
/// reads as truncated (fail-safe direction).
pub(crate) async fn read_capped(
    response: reqwest::Response,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), io::Error> {
    let mut bytes: Vec<u8> = Vec::with_capacity(max_bytes.min(65_536));
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| io::Error::other(render_cause(&error)))?;
        let remaining = max_bytes.saturating_sub(bytes.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        bytes.extend_from_slice(&chunk[..take]);
    }
    let truncated = bytes.len() >= max_bytes;
    Ok((bytes, truncated))
}

async fn fetch_async(
    url_str: &str,
    max_bytes: usize,
    allow_private: bool,
    initial_pin: Option<SocketAddr>,
) -> io::Result<HttpFetchOutput> {
    // Cycle 2 (critical — DNS rebinding, FULL fix): redirects are followed
    // MANUALLY with a fresh, pinned client per hop. The redirect-policy
    // approach validated each destination but reqwest then connected via its
    // own fresh resolution — the rebind window existed on every hop, including
    // the initial request. Here, each request's host is resolved once by the
    // gate, the validated address is pinned into that request's client, and
    // the response's Location (if a redirect) starts the next validated hop.
    let client_for = |url: &str, pin: Option<SocketAddr>| -> io::Result<reqwest::Client> {
        let mut builder = chela_rpc::tls::client_builder()
            .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS))
            // no auto-follow: the loop below is the only follower
            .redirect(reqwest::redirect::Policy::none());
        if let Some(addr) = pin {
            if let Ok(parsed) = url::Url::parse(url) {
                if let Some(host) = parsed.host_str() {
                    builder = builder.resolve(host, addr);
                }
            }
        }
        // Round 3 (critical): a build failure must PROPAGATE. `unwrap_or_default`
        // here would silently drop BOTH the DNS pin and the no-follow policy —
        // the default client follows redirects itself and resolves DNS freely,
        // i.e. exactly the two controls this function exists to enforce.
        builder
            .build()
            .map_err(|error| io::Error::other(format!("http client build failed: {error}")))
    };

    let mut current_url = url_str.to_string();
    let mut current_pin = initial_pin;
    let mut hops = 0usize;
    let response = loop {
        if hops > MAX_REDIRECTS {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("too many redirects (max {MAX_REDIRECTS})"),
            ));
        }
        let client = client_for(&current_url, current_pin)?;
        let response =
            client.get(&current_url).send().await.map_err(|error| {
                io::Error::new(reqwest_error_kind(&error), render_cause(&error))
            })?;
        let status = response.status();
        if status.is_redirection() {
            let location = response
                .headers()
                .get("location")
                .and_then(|value| value.to_str().ok())
                .ok_or_else(|| {
                    io::Error::other(format!(
                        "{current_url} redirected without a Location header"
                    ))
                })?
                .to_string();
            let next = resolve_location(&current_url, &location)?;
            hops += 1;
            current_url = next.to_string();
            // Every hop goes through the SAME gate+pin as the initial request
            // — the rebind window does not reopen mid-chain.
            current_pin = validate_url_and_pin(&current_url, allow_private)?;
            continue;
        }
        break response;
    };

    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("unknown")
        .to_string();

    let (bytes, truncated) = read_capped(response, max_bytes).await?;

    // Cycle 2: signal lossy decoding rather than handing back U+FFFD soup
    // as if it were the page's text.
    let had_invalid_utf8 = core::str::from_utf8(&bytes).is_err();
    let raw = String::from_utf8_lossy(&bytes).into_owned();
    let content = if content_type.contains("html") {
        strip_html_tags(&raw)
    } else {
        raw
    };

    Ok(HttpFetchOutput {
        status,
        content,
        content_type,
        truncated,
        bytes_read: bytes.len(),
        had_invalid_utf8,
        source: "get".into(),
    })
}

/// Minimal HTML-to-text: drop tags, collapse whitespace. Not a parser — good
/// enough for the model to read a page body without the markup noise.
fn strip_html_tags(html: &str) -> String {
    let mut result = String::with_capacity(html.len());
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => result.push(ch),
            _ => {}
        }
    }
    result.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        http_fetch, strip_html_tags, validate_url, HttpFetchInput, DEFAULT_MAX_BYTES,
        HARD_MAX_BYTES,
    };

    #[test]
    fn non_http_schemes_are_rejected_before_any_request() {
        for url in ["file:///etc/passwd", "ftp://example.com/x", "gopher://x"] {
            let error = validate_url(url, false).expect_err("must reject non-http scheme");
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied, "{url}");
            assert!(error.to_string().contains("not allowed"), "{url}: {error}");
        }
    }

    /// PR #299 review round 1: all three v6 forms below PASSED validation
    /// before the fix, because the V6 arm only checked loopback/unspecified.
    /// Probe-verified against the `url` crate before writing this test.
    #[test]
    fn ipv6_mapped_link_local_and_unique_local_are_blocked() {
        for url in [
            "http://[::ffff:10.0.0.1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://[fe80::1]/",
            "http://[fc00::1]/",
            "http://[fd12:3456:789a::1]/",
        ] {
            let error = validate_url(url, false).expect_err("v6 private form must be blocked");
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied, "{url}");
        }
        // and the mapped form of a PUBLIC v4 still passes:
        assert!(validate_url("http://[::ffff:93.184.216.34]/", false).is_ok());
    }

    /// Cycle 2 (critical): the validated address must come back as a PIN, so
    /// the caller can make the connected IP the checked IP.
    #[test]
    fn validation_returns_a_pinnable_address_for_domains() {
        // A real resolvable public host returns Some(addr); the addr is what
        // ClientBuilder::resolve receives.
        let pin = super::validate_url_and_pin("https://one.one.one.one/", false)
            .expect("public host validates");
        let addr = pin.expect("domain pin must be Some for a resolvable host");
        // The pin itself must have passed the gate — check through the same
        // predicate the gate uses, not a hand-rolled variant.
        assert!(super::reject_private_ip(addr.ip()).is_ok());

        // allow_private opts out of pinning entirely.
        let pin = super::validate_url_and_pin("https://one.one.one.one/", true)
            .expect("allow_private validates");
        assert!(pin.is_none(), "operator opt-out must not pin");

        // Literal hosts pin their own address.
        let pin =
            super::validate_url_and_pin("http://93.184.216.34:8080/", false).expect("literal");
        assert_eq!(pin.expect("literal pin").port(), 8080);
    }

    /// Cycle 2: error text must not echo the resolved address.
    #[test]
    fn block_errors_do_not_leak_the_resolved_address() {
        let error = validate_url("http://10.0.5.12/", false).expect_err("blocked");
        let text = error.to_string();
        assert!(!text.contains("10.0.5.12"), "error leaks topology: {text}");
    }

    /// Round 3: CGNAT 100.64.0.0/10 is blocked, both literal and mapped-v6.
    #[test]
    fn cgnat_range_is_blocked() {
        for url in [
            "http://100.64.0.1/",
            "http://100.127.255.254/",
            "http://[::ffff:100.64.0.1]/",
        ] {
            let error = validate_url(url, false).expect_err("CGNAT must be blocked");
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied, "{url}");
        }
        // Boundaries: 100.63.x.x (public) passes, 100.128.x.x (public) passes.
        assert!(validate_url("http://100.63.255.255/", false).is_ok());
        assert!(validate_url("http://100.128.0.0/", false).is_ok());
    }

    #[test]
    fn unresolvable_domains_fail_closed_not_open() {
        // A domain that cannot resolve must be REFUSED, not waved through:
        // the old `if let Ok(addrs)` skipped the check entirely on DNS error
        // and reqwest would have connected using its own later resolution.
        let error = validate_url("http://definitely-not-a-real-host.invalid/", false)
            .expect_err("unresolvable domain must fail closed");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("fail-closed"), "{error}");
    }

    #[test]
    fn loopback_and_private_ips_are_blocked() {
        for url in [
            "http://127.0.0.1/",
            "http://localhost/",
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://169.254.169.254/",
            "http://[::1]/",
        ] {
            let error = validate_url(url, false).expect_err("must block private destination");
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied, "{url}");
        }
    }

    #[test]
    fn allow_private_permits_internal_destinations() {
        assert!(validate_url("http://127.0.0.1:8080/health", true).is_ok());
        assert!(validate_url("http://10.0.0.5/api", true).is_ok());
    }

    #[test]
    fn public_https_urls_pass_validation() {
        assert!(validate_url("https://example.com/page", false).is_ok());
        assert!(validate_url("http://93.184.216.34/", false).is_ok());
    }

    #[test]
    fn invalid_urls_are_input_errors() {
        let error = validate_url("not a url at all", false).expect_err("must reject");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn fetch_input_rejects_unknown_fields_so_allow_private_cannot_be_smuggled() {
        // R3: `allow_private` must not be reachable from the model's arguments.
        let smuggle = serde_json::from_str::<HttpFetchInput>(
            r#"{"url": "https://example.com", "allow_private": true}"#,
        );
        assert!(smuggle.is_err(), "allow_private must not deserialize");
        let ok: HttpFetchInput =
            serde_json::from_str(r#"{"url": "https://example.com"}"#).expect("valid input");
        assert_eq!(ok.url, "https://example.com");
        assert_eq!(ok.max_bytes, None);
        assert_eq!(ok.prefer_raw, None);
        let with_raw: HttpFetchInput =
            serde_json::from_str(r#"{"url": "https://example.com", "prefer_raw": true}"#)
                .expect("prefer_raw is a valid field");
        assert_eq!(with_raw.prefer_raw, Some(true));
    }

    /// Cycle 2: redirect Location resolution — absolute, path-relative, and
    /// relative-reference forms all land on the intended destination.
    #[test]
    fn resolve_location_handles_absolute_and_relative_forms() {
        let abs = super::resolve_location("https://a.example/x/y", "http://b.example/z")
            .expect("absolute");
        assert_eq!(abs.as_str(), "http://b.example/z");

        let path_rel = super::resolve_location("https://a.example/x/y", "/rooted").expect("rooted");
        assert_eq!(path_rel.as_str(), "https://a.example/rooted");

        let doc_rel = super::resolve_location("https://a.example/x/y", "sib").expect("sib");
        assert_eq!(doc_rel.as_str(), "https://a.example/x/sib");

        // A garbage Location is joined LENIENTLY by `Url::join` (as a path) —
        // that is safe here precisely because the joined result still passes
        // through `validate_url_and_pin`'s scheme/host gate before any
        // connection. Assert what actually protects us: the joined URL stays
        // on the ORIGINAL scheme+host when the Location is not a valid URL.
        let garbage = super::resolve_location("https://a.example/x", "::not a url::")
            .expect("join is lenient, not fallible");
        assert_eq!(garbage.scheme(), "https");
        assert_eq!(garbage.host_str(), Some("a.example"));
    }

    #[test]
    fn http_fetch_blocks_private_targets_end_to_end() {
        let error = http_fetch(
            HttpFetchInput {
                url: "http://127.0.0.1:1/".to_string(),
                max_bytes: None,
                prefer_raw: None,
            },
            false,
        )
        .expect_err("localhost must be refused without operator opt-in");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn html_stripping_removes_tags_and_collapses_whitespace() {
        assert_eq!(
            strip_html_tags("<html><body>  hello   <b>world</b>\n</body></html>"),
            "hello world"
        );
        assert_eq!(strip_html_tags("no tags here"), "no tags here");
    }

    #[test]
    fn byte_defaults_are_the_documented_ones() {
        assert_eq!(DEFAULT_MAX_BYTES, 100_000);
        assert_eq!(HARD_MAX_BYTES, 1_000_000);
    }

    // ---------- chela#609: HAL dual-path tests ----------

    use super::{
        combine_results, decide_path, hal_available, has_userinfo, FetchPath, HalContent,
        HttpFetchOutput, HAL_MAX_BYTES,
    };

    #[test]
    fn decide_path_no_key_is_get_only() {
        assert_eq!(decide_path(false, false, false, false), FetchPath::GetOnly);
    }

    #[test]
    fn decide_path_prefer_raw_is_get_only() {
        assert_eq!(decide_path(true, true, true, false), FetchPath::GetOnly);
    }

    #[test]
    fn decide_path_private_url_is_get_with_note() {
        let path = decide_path(false, true, false, false);
        assert!(matches!(path, FetchPath::GetOnlyWithNote(ref n) if n.contains("not public")));
    }

    #[test]
    fn decide_path_userinfo_is_get_with_note() {
        let path = decide_path(false, true, true, true);
        assert!(matches!(path, FetchPath::GetOnlyWithNote(ref n) if n.contains("credentials")));
    }

    #[test]
    fn decide_path_all_clear_is_dual() {
        assert_eq!(decide_path(false, true, true, false), FetchPath::DualPath);
    }

    #[test]
    fn has_userinfo_detects_credentials() {
        assert!(has_userinfo("https://user:pass@example.com/"));
        assert!(has_userinfo("https://user@example.com/"));
        assert!(!has_userinfo("https://example.com/"));
        assert!(!has_userinfo("not-a-url"));
    }

    #[test]
    fn hal_available_respects_env() {
        let _guard = crate::test_env_lock();
        let saved = std::env::var("HAL_API_KEY").ok();
        std::env::set_var("HAL_API_KEY", "test-key");
        assert!(hal_available());
        std::env::set_var("HAL_API_KEY", "");
        assert!(!hal_available());
        std::env::set_var("HAL_API_KEY", "   ");
        assert!(!hal_available());
        std::env::remove_var("HAL_API_KEY");
        assert!(!hal_available());
        match saved {
            Some(v) => std::env::set_var("HAL_API_KEY", v),
            None => std::env::remove_var("HAL_API_KEY"),
        }
    }

    #[test]
    fn validate_private_url_rejected_for_hal() {
        assert!(super::validate_url_and_pin("http://127.0.0.1/", false).is_err());
    }

    fn make_get_output(content: &str) -> HttpFetchOutput {
        HttpFetchOutput {
            status: 200,
            content: content.to_string(),
            content_type: "text/html".into(),
            truncated: false,
            bytes_read: content.len(),
            had_invalid_utf8: false,
            source: "get".into(),
        }
    }

    #[test]
    fn combine_both_ok_produces_hal_get() {
        let hal = Ok(HalContent {
            title: Some("Page".into()),
            content: "markdown body".into(),
            truncated: false,
        });
        let get = Ok(make_get_output("plain text"));
        let result = combine_results(hal, get, None).expect("should succeed");
        assert_eq!(result.source, "hal+get");
        assert!(result.content.contains("## HAL Headless Scrape"));
        assert!(result.content.contains("# Page"));
        assert!(result.content.contains("## Plain GET"));
        assert!(result.content.contains("plain text"));
    }

    #[test]
    fn combine_hal_fail_get_ok() {
        let hal: Result<HalContent, String> = Err("timeout".into());
        let get = Ok(make_get_output("fallback content"));
        let result = combine_results(hal, get, None).expect("should succeed");
        assert_eq!(result.source, "get");
        assert!(result.content.contains("fallback content"));
        assert!(result.content.contains("[note: HAL failed: timeout]"));
    }

    #[test]
    fn combine_get_fail_hal_ok() {
        let hal = Ok(HalContent {
            title: None,
            content: "hal content".into(),
            truncated: false,
        });
        let get: Result<HttpFetchOutput, std::io::Error> =
            Err(std::io::Error::other("connection refused"));
        let result = combine_results(hal, get, None).expect("should succeed");
        assert_eq!(result.source, "hal");
        assert!(result.content.contains("hal content"));
        assert!(result.content.contains("[note: plain GET failed:"));
    }

    #[test]
    fn combine_both_fail_is_error() {
        let hal: Result<HalContent, String> = Err("hal err".into());
        let get: Result<HttpFetchOutput, std::io::Error> = Err(std::io::Error::other("get err"));
        let err = combine_results(hal, get, None).expect_err("both fail = error");
        let text = err.to_string();
        assert!(text.contains("hal err"));
        assert!(text.contains("get err"));
    }

    #[test]
    fn combine_title_prepended() {
        let hal = Ok(HalContent {
            title: Some("My Title".into()),
            content: "body".into(),
            truncated: false,
        });
        let get = Ok(make_get_output("raw"));
        let result = combine_results(hal, get, None).unwrap();
        assert!(result.content.contains("# My Title\n\nbody"));
    }

    #[test]
    fn hal_constants_match_plan() {
        assert_eq!(HAL_MAX_BYTES, 256 * 1024);
        assert_eq!(super::HAL_ENVELOPE_MAX, 512 * 1024);
        assert_eq!(super::HAL_TIMEOUT, Duration::from_secs(90));
    }

    #[test]
    fn mock_hal_scrape_sends_correct_request() {
        let _guard = crate::test_env_lock();
        let saved_key = std::env::var("HAL_API_KEY").ok();
        std::env::set_var("HAL_API_KEY", "test-key-123");

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let endpoint = format!("http://127.0.0.1:{port}");

        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = std::io::Read::read(&mut stream, &mut buf).unwrap();
            let request = String::from_utf8_lossy(&buf[..n]).to_string();

            let body = "{\"title\":\"Test Page\",\"content\":\"# Hello\\n\\nWorld\"}";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            std::io::Write::write_all(&mut stream, response.as_bytes()).unwrap();
            request
        });

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = rt.block_on(super::scrape_via_hal(
            &endpoint,
            "https://example.com/page",
            HAL_MAX_BYTES,
        ));

        let request = handle.join().unwrap();
        let request_lower = request.to_lowercase();
        assert!(
            request_lower.contains("x-api-key: test-key-123"),
            "missing X-API-Key header in: {request}"
        );
        assert!(request.contains("example.com/page"));

        // AC8: HAL request must not carry credentials from the GET path
        assert!(
            !request_lower.contains("cookie:"),
            "HAL request must not contain cookies"
        );
        assert!(
            !request_lower.contains("authorization:"),
            "HAL request must not contain authorization header"
        );

        let content = result.expect("mock HAL should succeed");
        assert_eq!(content.title.as_deref(), Some("Test Page"));
        assert!(content.content.contains("Hello"));
        assert!(!content.truncated);

        match saved_key {
            Some(v) => std::env::set_var("HAL_API_KEY", v),
            None => std::env::remove_var("HAL_API_KEY"),
        }
    }

    #[test]
    fn mock_hal_oversized_content_truncated() {
        let _guard = crate::test_env_lock();
        let saved_key = std::env::var("HAL_API_KEY").ok();
        std::env::set_var("HAL_API_KEY", "test-key");

        let large_content = "x".repeat(300 * 1024);
        let response_body = serde_json::json!({
            "title": "Big Page",
            "content": large_content,
        })
        .to_string();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let endpoint = format!("http://127.0.0.1:{port}");

        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = std::io::Read::read(&mut stream, &mut buf);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            std::io::Write::write_all(&mut stream, response.as_bytes()).unwrap();
        });

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = rt.block_on(super::scrape_via_hal(
            &endpoint,
            "https://example.com/",
            HAL_MAX_BYTES,
        ));
        handle.join().unwrap();

        let hal = result.expect("should succeed with truncation");
        assert!(hal.truncated, "content >256KB must be truncated");
        assert!(
            hal.content.len() <= HAL_MAX_BYTES,
            "content must be capped at 256KB, got {}",
            hal.content.len()
        );

        match saved_key {
            Some(v) => std::env::set_var("HAL_API_KEY", v),
            None => std::env::remove_var("HAL_API_KEY"),
        }
    }

    #[test]
    fn mock_hal_oversized_envelope_rejected() {
        let _guard = crate::test_env_lock();
        let saved_key = std::env::var("HAL_API_KEY").ok();
        std::env::set_var("HAL_API_KEY", "test-key");

        let huge_content = "y".repeat(600 * 1024);
        let response_body = format!(r#"{{"title":"Huge","content":"{huge_content}"}}"#);

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let endpoint = format!("http://127.0.0.1:{port}");

        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = std::io::Read::read(&mut stream, &mut buf);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            std::io::Write::write_all(&mut stream, response.as_bytes()).unwrap();
        });

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = rt.block_on(super::scrape_via_hal(
            &endpoint,
            "https://example.com/",
            HAL_MAX_BYTES,
        ));
        handle.join().unwrap();

        let err = result.expect_err("should reject oversized envelope");
        assert!(
            err.contains("512KB") || err.contains("envelope"),
            "error should mention envelope limit: {err}"
        );

        match saved_key {
            Some(v) => std::env::set_var("HAL_API_KEY", v),
            None => std::env::remove_var("HAL_API_KEY"),
        }
    }

    #[test]
    fn mock_hal_error_surfaces_detail() {
        let _guard = crate::test_env_lock();
        let saved_key = std::env::var("HAL_API_KEY").ok();
        std::env::set_var("HAL_API_KEY", "bad-key");

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let endpoint = format!("http://127.0.0.1:{port}");

        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = std::io::Read::read(&mut stream, &mut buf).unwrap();
            let body = r#"{"detail":"invalid API key"}"#;
            let response = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            std::io::Write::write_all(&mut stream, response.as_bytes()).unwrap();
        });

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = rt.block_on(super::scrape_via_hal(
            &endpoint,
            "https://example.com/",
            HAL_MAX_BYTES,
        ));

        handle.join().unwrap();
        let err = result.expect_err("401 should error");
        assert!(err.contains("invalid API key"), "got: {err}");

        match saved_key {
            Some(v) => std::env::set_var("HAL_API_KEY", v),
            None => std::env::remove_var("HAL_API_KEY"),
        }
    }

    // ---------- chela#452: the error keeps its cause ----------

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    async fn get(url: String) -> Result<reqwest::Response, reqwest::Error> {
        chela_rpc::tls::client_builder()
            .build()
            .unwrap()
            .get(url)
            .send()
            .await
    }

    /// A port with nothing listening.
    fn closed_port() -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    }

    #[test]
    fn send_error_names_its_cause() {
        let url = format!("http://127.0.0.1:{}/", closed_port());
        let error = block_on(super::fetch_async(&url, 1000, true, None)).unwrap_err();
        let text = error.to_string();
        assert!(text.starts_with("error sending request"), "{text}");
        assert!(text.contains("): "), "no cause after the head: {text}");
        assert!(text.to_lowercase().contains("refused"), "{text}");
    }

    #[test]
    fn hal_send_error_names_its_cause() {
        let _guard = crate::test_env_lock();
        let saved_key = std::env::var("HAL_API_KEY").ok();
        std::env::set_var("HAL_API_KEY", "k-452");
        let endpoint = format!("http://127.0.0.1:{}", closed_port());
        let result = block_on(super::scrape_via_hal(
            &endpoint,
            "https://example.com/",
            1000,
        ));
        match saved_key {
            Some(v) => std::env::set_var("HAL_API_KEY", v),
            None => std::env::remove_var("HAL_API_KEY"),
        }
        let text = result.map(|_| ()).unwrap_err();
        assert!(text.starts_with("HAL request failed: "), "{text}");
        assert!(text.to_lowercase().contains("refused"), "{text}");
        assert!(
            !text.contains("k-452"),
            "the API key must not be shown: {text}"
        );
    }

    #[test]
    fn mid_stream_body_error_names_its_cause() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = std::io::Read::read(&mut stream, &mut buf);
            let cut = b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nshort";
            std::io::Write::write_all(&mut stream, cut).unwrap();
        });
        let error = block_on(async {
            let response = get(format!("http://127.0.0.1:{port}/")).await.unwrap();
            super::read_capped(response, 1000).await.unwrap_err()
        });
        server.join().unwrap();
        let text = error.to_string();
        assert!(text.starts_with("error decoding response body"), "{text}");
        assert!(text.contains(": "), "no cause after the head: {text}");
    }

    #[test]
    fn render_cause_adds_no_userinfo_to_the_head() {
        let url = format!("http://u452:pw452@127.0.0.1:{}/", closed_port());
        let error = block_on(get(url)).unwrap_err();
        let head = error.to_string();
        let shown = super::render_cause(&error);
        let added = shown.strip_prefix(&head).expect("the head is kept");
        assert!(
            !added.contains("pw452") && !added.contains("u452"),
            "the cause chain added userinfo: {added}"
        );
    }
}
