//! `web_search` — multi-backend web search with fallback (#587).
//!
//! Backends: Tavily (primary, API key) → Brave (fallback 1, API key) → DuckDuckGo
//! (fallback 2, best-effort zero-config). Each backend gets a 5s timeout; the
//! entire fallback loop has a 15s total deadline. Responses are capped at 256KB
//! via `http::read_capped` (shared with `http_fetch`).
//!
//! DDG is best-effort — it rate-limits aggressively per IP (HTTP 202 challenge page
//! after ~1 request). `DdgChallenge` guides operators to set `TAVILY_API_KEY` or
//! `BRAVE_SEARCH_API_KEY` for reliable search.

use std::collections::HashSet;
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;

const MAX_QUERY_LEN: usize = 400;
const MAX_QUERY_WORDS: usize = 75;
const MAX_NUM_RESULTS: u32 = 20;
const RESPONSE_CAP: usize = 256 * 1024;
const PER_BACKEND_TIMEOUT: Duration = Duration::from_secs(5);
const TOTAL_DEADLINE: Duration = Duration::from_secs(15);
const MAX_TITLE_LEN: usize = 500;
const MAX_SNIPPET_LEN: usize = 1000;
const MAX_URL_LEN: usize = 2048;
const MAX_ERROR_LEN: usize = 500;

/// chela#452: send errors keep their cause.
use chela_rpc::tls::render_cause;

const DDG_USER_AGENT: &str = "curl/8.7.1";

struct Endpoints {
    tavily: &'static str,
    brave: &'static str,
    ddg: &'static str,
}

impl Endpoints {
    const fn production() -> Self {
        Self {
            tavily: "https://api.tavily.com/search",
            brave: "https://api.search.brave.com/res/v1/web/search",
            ddg: "https://html.duckduckgo.com/html/",
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WebSearchInput {
    query: String,
    num_results: Option<u32>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct WebSearchResult {
    pub title: String,
    pub url: String,
    pub snippet: String,
}

#[derive(Debug)]
enum SearchError {
    Terminal(String),
    Transient(String),
}

impl std::fmt::Display for SearchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Terminal(msg) | Self::Transient(msg) => f.write_str(msg),
        }
    }
}

fn validate_query(query: &str) -> Result<(), String> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err("query must not be empty or whitespace-only".into());
    }
    if query.len() > MAX_QUERY_LEN {
        return Err(format!(
            "query exceeds {MAX_QUERY_LEN} characters (got {})",
            query.len()
        ));
    }
    let word_count = trimmed.split_whitespace().count();
    if word_count > MAX_QUERY_WORDS {
        return Err(format!(
            "query exceeds {MAX_QUERY_WORDS} words (got {word_count})"
        ));
    }
    Ok(())
}

fn truncate_unicode(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut result = s[..end].to_string();
    result.push('…');
    result
}

fn sanitize_error(msg: &str) -> String {
    truncate_unicode(msg, MAX_ERROR_LEN)
}

fn is_key_present(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .is_some()
}

fn validate_url(url_str: &str) -> Option<String> {
    if url_str.len() > MAX_URL_LEN {
        return None;
    }
    let parsed = url::Url::parse(url_str).ok()?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    Some(url_str.to_string())
}

pub(crate) fn search(input: &Value) -> Result<String, String> {
    let parsed: WebSearchInput =
        serde_json::from_value(input.clone()).map_err(|e| e.to_string())?;
    validate_query(&parsed.query)?;
    let num_results = parsed.num_results.unwrap_or(5).clamp(1, MAX_NUM_RESULTS);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime error: {e}"))?;
    let results = runtime.block_on(search_async(
        &parsed.query,
        num_results,
        &Endpoints::production(),
    ))?;
    serde_json::to_string(&results).map_err(|e| format!("serialization error: {e}"))
}

async fn search_async(
    query: &str,
    num_results: u32,
    endpoints: &Endpoints,
) -> Result<Vec<WebSearchResult>, String> {
    let deadline = tokio::time::Instant::now() + TOTAL_DEADLINE;
    let has_tavily = is_key_present("TAVILY_API_KEY");
    let has_brave = is_key_present("BRAVE_SEARCH_API_KEY");

    #[derive(Debug)]
    struct BackendAttempt {
        name: &'static str,
        error: String,
    }

    let mut attempts: Vec<BackendAttempt> = Vec::new();
    let backends: Vec<(&str, bool)> =
        vec![("tavily", has_tavily), ("brave", has_brave), ("ddg", true)];

    for (name, available) in &backends {
        if !available {
            continue;
        }
        let remaining = deadline.duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let timeout = PER_BACKEND_TIMEOUT.min(remaining);
        let result = tokio::time::timeout(timeout, async {
            match *name {
                "tavily" => search_tavily(query, num_results, endpoints.tavily).await,
                "brave" => search_brave(query, num_results, endpoints.brave).await,
                "ddg" => search_ddg(query, num_results, endpoints.ddg).await,
                _ => Err(SearchError::Terminal("unknown backend".into())),
            }
        })
        .await;

        match result {
            Ok(Ok(results)) => {
                let mut filtered: Vec<WebSearchResult> = Vec::new();
                let mut seen_urls = HashSet::new();
                for mut r in results {
                    if let Some(valid) = validate_url(&r.url) {
                        if seen_urls.insert(valid.clone()) {
                            r.title = truncate_unicode(&r.title, MAX_TITLE_LEN);
                            r.snippet = truncate_unicode(&r.snippet, MAX_SNIPPET_LEN);
                            r.url = valid;
                            filtered.push(r);
                        }
                    }
                    if filtered.len() >= num_results as usize {
                        break;
                    }
                }
                return Ok(filtered);
            }
            Ok(Err(SearchError::Terminal(msg))) => {
                attempts.push(BackendAttempt {
                    name,
                    error: sanitize_error(&msg),
                });
            }
            Ok(Err(SearchError::Transient(msg))) => {
                attempts.push(BackendAttempt {
                    name,
                    error: sanitize_error(&msg),
                });
            }
            Err(_elapsed) => {
                attempts.push(BackendAttempt {
                    name,
                    error: format!("timeout after {}ms", timeout.as_millis()),
                });
            }
        }
    }

    let attempted_names: Vec<&str> = attempts.iter().map(|a| a.name).collect();
    for &(name, available) in &backends {
        if !attempted_names.contains(&name) {
            let reason = if !available {
                "skipped: no API key"
            } else {
                "skipped: deadline exhausted"
            };
            attempts.push(BackendAttempt {
                name,
                error: reason.to_string(),
            });
        }
    }

    let diag = attempts
        .iter()
        .map(|a| format!("{} ({})", a.name, a.error))
        .collect::<Vec<_>>()
        .join(", ");
    Err(sanitize_error(&format!("web_search failed: {diag}")))
}

async fn read_capped_bytes(response: reqwest::Response) -> Result<(Vec<u8>, bool), SearchError> {
    crate::http::read_capped(response, RESPONSE_CAP)
        .await
        .map_err(|e| SearchError::Transient(format!("read error: {e}")))
}

fn build_client() -> Result<reqwest::Client, SearchError> {
    chela_rpc::tls::client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| SearchError::Terminal(format!("client build: {e}")))
}

fn classify_status(status: u16, backend: &str) -> Result<(), SearchError> {
    match status {
        200 => Ok(()),
        202 if backend == "ddg" => Err(SearchError::Terminal(
            "DDG returned a challenge page (rate-limited). \
             Set TAVILY_API_KEY or BRAVE_SEARCH_API_KEY for reliable search."
                .into(),
        )),
        301 | 302 | 303 | 307 | 308 => Err(SearchError::Terminal(format!(
            "{backend}: HTTP {status} redirect"
        ))),
        401 | 403 => Err(SearchError::Terminal(format!(
            "{backend}: HTTP {status} — check API key"
        ))),
        429 => Err(SearchError::Transient(format!(
            "{backend}: HTTP 429 rate limited"
        ))),
        s if (400..500).contains(&s) => Err(SearchError::Terminal(format!("{backend}: HTTP {s}"))),
        s if s >= 500 => Err(SearchError::Transient(format!("{backend}: HTTP {s}"))),
        s => Err(SearchError::Terminal(format!("{backend}: HTTP {s}"))),
    }
}

// --- Tavily ---

#[derive(Deserialize)]
struct TavilyResponse {
    results: Vec<TavilyResult>,
}

#[derive(Deserialize)]
struct TavilyResult {
    title: String,
    url: String,
    content: String,
}

async fn search_tavily(
    query: &str,
    num_results: u32,
    endpoint: &str,
) -> Result<Vec<WebSearchResult>, SearchError> {
    let key = std::env::var("TAVILY_API_KEY")
        .map_err(|_| SearchError::Transient("TAVILY_API_KEY not set".into()))?;
    let client = build_client()?;
    let body = serde_json::json!({
        "query": query,
        "max_results": num_results,
        "search_depth": "basic"
    });
    let response = client
        .post(endpoint)
        .header("Authorization", format!("Bearer {}", key))
        .json(&body)
        .send()
        .await
        .map_err(|e| SearchError::Transient(format!("tavily: {}", render_cause(&e))))?;

    let status = response.status().as_u16();
    classify_status(status, "tavily")?;

    let (bytes, truncated) = read_capped_bytes(response).await?;
    if truncated {
        return Err(SearchError::Terminal("tavily: response too large".into()));
    }
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let parsed: TavilyResponse = serde_json::from_str(&text)
        .map_err(|e| SearchError::Terminal(format!("tavily parse: {e}")))?;
    Ok(parsed
        .results
        .into_iter()
        .map(|r| WebSearchResult {
            title: r.title,
            url: r.url,
            snippet: r.content,
        })
        .collect())
}

// --- Brave ---

#[derive(Deserialize)]
struct BraveResponse {
    web: Option<BraveWeb>,
}

#[derive(Deserialize)]
struct BraveWeb {
    results: Vec<BraveResult>,
}

#[derive(Deserialize)]
struct BraveResult {
    title: String,
    url: String,
    description: String,
}

async fn search_brave(
    query: &str,
    num_results: u32,
    endpoint: &str,
) -> Result<Vec<WebSearchResult>, SearchError> {
    let key = std::env::var("BRAVE_SEARCH_API_KEY")
        .map_err(|_| SearchError::Transient("BRAVE_SEARCH_API_KEY not set".into()))?;
    let client = build_client()?;
    let response = client
        .get(endpoint)
        .header("X-Subscription-Token", &key)
        .header("Accept", "application/json")
        .query(&[("q", query), ("count", &num_results.to_string())])
        .send()
        .await
        .map_err(|e| SearchError::Transient(format!("brave: {}", render_cause(&e))))?;

    let status = response.status().as_u16();
    classify_status(status, "brave")?;

    let (bytes, truncated) = read_capped_bytes(response).await?;
    if truncated {
        return Err(SearchError::Terminal("brave: response too large".into()));
    }
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let parsed: BraveResponse = serde_json::from_str(&text)
        .map_err(|e| SearchError::Terminal(format!("brave parse: {e}")))?;
    let results = match parsed.web {
        Some(w) => w
            .results
            .into_iter()
            .map(|r| WebSearchResult {
                title: r.title,
                url: r.url,
                snippet: r.description,
            })
            .collect(),
        None => {
            return Err(SearchError::Transient(
                "brave: unexpected response shape (no web results)".into(),
            ))
        }
    };
    Ok(results)
}

// --- DuckDuckGo ---

async fn search_ddg(
    query: &str,
    num_results: u32,
    endpoint: &str,
) -> Result<Vec<WebSearchResult>, SearchError> {
    let client = build_client()?;
    let response = client
        .get(endpoint)
        .header("User-Agent", DDG_USER_AGENT)
        .query(&[("q", query)])
        .send()
        .await
        .map_err(|e| SearchError::Transient(format!("ddg: {}", render_cause(&e))))?;

    let status = response.status().as_u16();
    classify_status(status, "ddg")?;

    let (bytes, truncated) = read_capped_bytes(response).await?;
    if truncated {
        return Err(SearchError::Terminal("ddg: response too large".into()));
    }
    let html = String::from_utf8_lossy(&bytes).into_owned();
    let mut results = parse_ddg_html(&html)?;
    results.truncate(num_results as usize);
    Ok(results)
}

// --- DDG HTML parser ---

fn parse_tag_attrs(tag: &str) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    let tag = tag.trim();
    // Skip past the tag name
    let content = match tag.find(char::is_whitespace) {
        Some(i) => &tag[i..],
        None => return attrs,
    };
    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        // Skip whitespace
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len || bytes[i] == b'>' || bytes[i] == b'/' {
            break;
        }
        // Read attribute name
        let name_start = i;
        while i < len
            && bytes[i] != b'='
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'>'
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let name = &content[name_start..i];
        if name.is_empty() {
            i += 1;
            continue;
        }
        // Skip whitespace around =
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len || bytes[i] != b'=' {
            // Boolean attribute (no value)
            attrs.push((name.to_ascii_lowercase(), String::new()));
            continue;
        }
        i += 1; // skip '='
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            attrs.push((name.to_ascii_lowercase(), String::new()));
            break;
        }
        // Read value
        let value = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i += 1;
            let val_start = i;
            while i < len && bytes[i] != quote {
                i += 1;
            }
            let val = &content[val_start..i];
            if i < len {
                i += 1; // skip closing quote
            }
            val.to_string()
        } else {
            let val_start = i;
            while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                i += 1;
            }
            content[val_start..i].to_string()
        };
        attrs.push((name.to_ascii_lowercase(), value));
    }
    attrs
}

fn get_attr(tag: &str, name: &str) -> Option<String> {
    parse_tag_attrs(tag)
        .into_iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v)
}

fn has_class_token(tag: &str, token: &str) -> bool {
    get_attr(tag, "class")
        .map(|cls| cls.split_ascii_whitespace().any(|t| t == token))
        .unwrap_or(false)
}

fn decode_entities(s: &str) -> String {
    let mut result = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '&' {
            result.push(ch);
            continue;
        }
        let mut entity = String::new();
        for ec in chars.by_ref() {
            if ec == ';' {
                break;
            }
            entity.push(ec);
            if entity.len() > 10 {
                break;
            }
        }
        match entity.as_str() {
            "amp" => result.push('&'),
            "lt" => result.push('<'),
            "gt" => result.push('>'),
            "quot" => result.push('"'),
            "#39" | "apos" => result.push('\''),
            s if s.starts_with("#x") || s.starts_with("#X") => {
                if let Ok(n) = u32::from_str_radix(&s[2..], 16) {
                    if let Some(c) = char::from_u32(n) {
                        result.push(c);
                    }
                }
            }
            s if s.starts_with('#') => {
                if let Ok(n) = s[1..].parse::<u32>() {
                    if let Some(c) = char::from_u32(n) {
                        result.push(c);
                    }
                }
            }
            _ => {
                result.push('&');
                result.push_str(&entity);
            }
        }
    }
    result
}

fn strip_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn percent_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(byte) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
            {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_uddg(href: &str) -> String {
    if let Some(rest) = href
        .strip_prefix("//duckduckgo.com/l/?uddg=")
        .or_else(|| href.strip_prefix("/l/?uddg="))
    {
        let encoded = rest.split('&').next().unwrap_or(rest);
        percent_decode(encoded)
    } else {
        href.to_string()
    }
}

fn find_opening_tags<'a>(html: &'a str, tag_name: &str) -> Vec<(usize, &'a str)> {
    let mut results = Vec::new();
    let pattern = format!("<{}", tag_name);
    let mut search_from = 0;
    while let Some(start) = html[search_from..].find(&pattern) {
        let abs_start = search_from + start;
        let after_name = abs_start + pattern.len();
        // Ensure it's actually <tagname and not <tagnamefoo
        if after_name < html.len() {
            let next_byte = html.as_bytes()[after_name];
            if next_byte.is_ascii_whitespace() || next_byte == b'>' || next_byte == b'/' {
                if let Some(end) = html[abs_start..].find('>') {
                    let tag = &html[abs_start..abs_start + end + 1];
                    results.push((abs_start, tag));
                }
            }
        }
        search_from = abs_start + 1;
    }
    results
}

fn parse_ddg_html(html: &str) -> Result<Vec<WebSearchResult>, SearchError> {
    // Challenge detection (form-based)
    for (_, tag) in find_opening_tags(html, "form") {
        if let Some(id) = get_attr(tag, "id") {
            let id_lower = id.to_ascii_lowercase();
            if id_lower.contains("challenge") || id_lower.contains("captcha") {
                return Err(SearchError::Terminal(
                    "DDG returned a challenge page (rate-limited). \
                     Set TAVILY_API_KEY or BRAVE_SEARCH_API_KEY for reliable search."
                        .into(),
                ));
            }
        }
    }

    // No-results detection (structural)
    for (_, tag) in find_opening_tags(html, "div") {
        if has_class_token(tag, "no-results") {
            return Ok(Vec::new());
        }
    }

    // Split into result regions
    let mut region_starts: Vec<usize> = Vec::new();
    for (pos, tag) in find_opening_tags(html, "div") {
        if has_class_token(tag, "result") {
            region_starts.push(pos);
        }
    }

    if region_starts.is_empty() {
        return Err(SearchError::Terminal(
            "ddg: unexpected page layout (no result containers found)".into(),
        ));
    }

    let mut results = Vec::new();
    let mut seen_urls = HashSet::new();

    for (idx, &start) in region_starts.iter().enumerate() {
        let end = region_starts.get(idx + 1).copied().unwrap_or(html.len());
        let region = &html[start..end];

        // Find result__a anchor
        let anchors = find_opening_tags(region, "a");
        let result_anchor = anchors
            .iter()
            .find(|(_, tag)| has_class_token(tag, "result__a"));

        let (anchor_pos, anchor_tag) = match result_anchor {
            Some(&(pos, tag)) => (pos, tag),
            None => continue,
        };

        // Extract href
        let href = match get_attr(anchor_tag, "href") {
            Some(h) => h,
            None => continue,
        };

        // Extract title: from closing > of anchor tag to first </a>
        let tag_end = anchor_pos + anchor_tag.len();
        let region_after_tag = &region[tag_end..];
        let title = match region_after_tag.find("</a>") {
            Some(close_pos) => {
                let raw = &region_after_tag[..close_pos];
                strip_tags(raw).trim().to_string()
            }
            None => continue, // Missing </a> → skip
        };

        // Extract snippet
        let snippet = anchors
            .iter()
            .chain(find_opening_tags(region, "span").iter())
            .find(|(_, tag)| has_class_token(tag, "result__snippet"))
            .map(|&(pos, tag)| {
                let content_start = pos + tag.len();
                let rest = &region[content_start..];
                let close = rest
                    .find("</a>")
                    .or_else(|| rest.find("</span>"))
                    .unwrap_or_else(|| {
                        let cap = rest.len().min(2000);
                        // Clamp to a char boundary to avoid panic on multibyte text
                        rest.floor_char_boundary(cap)
                    });
                strip_tags(&rest[..close]).trim().to_string()
            })
            .unwrap_or_default();

        // Decode entities
        let href = decode_entities(&href);
        let href = decode_uddg(&href);
        let title = decode_entities(&title);
        let snippet = decode_entities(&snippet);

        // Validate URL
        if let Some(valid_url) = validate_url(&href) {
            if seen_urls.insert(valid_url.clone()) {
                results.push(WebSearchResult {
                    title,
                    url: valid_url,
                    snippet,
                });
            }
        }
    }

    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- Query validation (AC8) ---

    #[test]
    fn rejects_empty_query() {
        assert!(validate_query("").is_err());
    }

    #[test]
    fn rejects_whitespace_only_query() {
        assert!(validate_query("   ").is_err());
    }

    #[test]
    fn rejects_too_long_query() {
        let long = "x".repeat(401);
        assert!(validate_query(&long).is_err());
    }

    #[test]
    fn accepts_exactly_400_chars() {
        let exact = "x".repeat(400);
        assert!(validate_query(&exact).is_ok());
    }

    #[test]
    fn rejects_too_many_words() {
        let words = (0..76).map(|_| "word").collect::<Vec<_>>().join(" ");
        assert!(validate_query(&words).is_err());
    }

    #[test]
    fn accepts_exactly_75_words() {
        let words = (0..75).map(|_| "word").collect::<Vec<_>>().join(" ");
        assert!(validate_query(&words).is_ok());
    }

    // --- URL validation (AC11) ---

    #[test]
    fn rejects_overlong_url() {
        let long_url = format!("https://example.com/{}", "x".repeat(2100));
        assert!(validate_url(&long_url).is_none());
    }

    #[test]
    fn rejects_non_http_url() {
        assert!(validate_url("ftp://example.com/file").is_none());
        assert!(validate_url("file:///etc/passwd").is_none());
    }

    #[test]
    fn accepts_valid_http_url() {
        let url = "https://example.com/page?q=test";
        assert_eq!(validate_url(url), Some(url.to_string()));
    }

    // --- HTML entity decoder ---

    #[test]
    fn decodes_named_entities() {
        assert_eq!(decode_entities("&amp; &lt; &gt; &quot;"), "& < > \"");
    }

    #[test]
    fn decodes_numeric_entities() {
        assert_eq!(decode_entities("&#39;"), "'");
        assert_eq!(decode_entities("&#x27;"), "'");
        assert_eq!(decode_entities("&#X27;"), "'");
    }

    // --- parse_tag_attrs (AC6 — attribute-aware scanner) ---

    #[test]
    fn parses_double_quoted_attrs() {
        let attrs = parse_tag_attrs(r#"<a class="result__a" href="https://x.com">"#);
        assert_eq!(attrs.len(), 2);
        assert_eq!(attrs[0], ("class".into(), "result__a".into()));
        assert_eq!(attrs[1], ("href".into(), "https://x.com".into()));
    }

    #[test]
    fn parses_single_quoted_attrs() {
        let attrs = parse_tag_attrs("<div class='result result__a' id='main'>");
        assert_eq!(
            attrs.iter().find(|(n, _)| n == "class").unwrap().1,
            "result result__a"
        );
    }

    #[test]
    fn href_before_class_attribute_order() {
        let tag = r#"<a href="https://x.com" class="result__a">"#;
        assert!(has_class_token(tag, "result__a"));
        assert_eq!(get_attr(tag, "href").unwrap(), "https://x.com");
    }

    #[test]
    fn data_class_not_matched_as_class() {
        let tag = r#"<div data-class="result__a" class="other">"#;
        assert!(!has_class_token(tag, "result__a"));
        assert!(has_class_token(tag, "other"));
    }

    #[test]
    fn data_href_not_matched_as_href() {
        let tag = r#"<a data-href="https://bad.com" href="https://good.com">"#;
        assert_eq!(get_attr(tag, "href").unwrap(), "https://good.com");
    }

    #[test]
    fn title_attr_containing_class_not_matched() {
        let tag = r#"<a title='class="result__a"' class="other">"#;
        assert!(!has_class_token(tag, "result__a"));
        assert!(has_class_token(tag, "other"));
    }

    #[test]
    fn has_class_token_exact_match() {
        let tag = r#"<div class="result other">"#;
        assert!(has_class_token(tag, "result"));
        assert!(has_class_token(tag, "other"));
        assert!(!has_class_token(tag, "results"));
        assert!(!has_class_token(tag, "result--more"));
        assert!(!has_class_token(tag, "not-result"));
        assert!(!has_class_token(tag, "result__a-extra"));
    }

    // --- DDG parser (AC6) ---

    fn make_result_html(results: &[(&str, &str, &str, &str)]) -> String {
        let mut html = String::from("<html><body>");
        for (class, href, title, snippet) in results {
            html.push_str(&format!(
                r#"<div class="{class}"><a class="result__a" href="{href}">{title}</a>"#
            ));
            if !snippet.is_empty() {
                html.push_str(&format!(r#"<a class="result__snippet">{snippet}</a>"#));
            }
            html.push_str("</div>");
        }
        html.push_str("</body></html>");
        html
    }

    #[test]
    fn ddg_normal_results() {
        let html = make_result_html(&[
            ("result", "https://a.com", "Title A", "Snippet A"),
            ("result", "https://b.com", "Title B", "Snippet B"),
        ]);
        let results = parse_ddg_html(&html).unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].title, "Title A");
        assert_eq!(results[0].url, "https://a.com");
        assert_eq!(results[0].snippet, "Snippet A");
        assert_eq!(results[1].title, "Title B");
    }

    #[test]
    fn ddg_nested_title_markup() {
        let html = r#"<html><body>
        <div class="result">
            <a class="result__a" href="https://rust-lang.org"><b>Rust</b> programming
reference</a>
        </div>
        </body></html>"#;
        let results = parse_ddg_html(html).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].title, "Rust programming reference");
    }

    #[test]
    fn ddg_uddg_wrapper_decoded() {
        let html = make_result_html(&[(
            "result",
            "//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fpage&amp;rut=abc",
            "Title",
            "Snippet",
        )]);
        let results = parse_ddg_html(&html).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].url, "https://example.com/page");
    }

    #[test]
    fn ddg_html_entities_decoded() {
        let html = make_result_html(&[(
            "result",
            "https://example.com",
            "A &amp; B&#39;s &#x27;test&#x27;",
            "C &lt; D",
        )]);
        let results = parse_ddg_html(&html).unwrap();
        assert_eq!(results[0].title, "A & B's 'test'");
        assert_eq!(results[0].snippet, "C < D");
    }

    #[test]
    fn ddg_challenge_form_detected() {
        let html = r#"<html><body><form id="challenge-form" action="/challenge"><input/></form></body></html>"#;
        let err = parse_ddg_html(html).unwrap_err();
        assert!(matches!(err, SearchError::Terminal(_)));
        assert!(err.to_string().contains("challenge"));
    }

    #[test]
    fn ddg_no_results_structural() {
        let html = r#"<html><body><div class="no-results">No results found</div></body></html>"#;
        let results = parse_ddg_html(html).unwrap();
        assert!(results.is_empty());
    }

    #[test]
    fn ddg_no_results_text_in_title_not_treated_as_empty() {
        let html = make_result_html(&[(
            "result",
            "https://example.com",
            "No results found for your query",
            "Some snippet",
        )]);
        let results = parse_ddg_html(&html).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].title, "No results found for your query");
    }

    #[test]
    fn ddg_zero_containers_unexpected_layout() {
        let html = "<html><body><p>Something unexpected</p></body></html>";
        let err = parse_ddg_html(html).unwrap_err();
        assert!(matches!(err, SearchError::Terminal(_)));
        assert!(err.to_string().contains("unexpected"));
    }

    #[test]
    fn ddg_missing_result_a_skipped() {
        let html = r#"<html><body>
        <div class="result"><a href="https://nav.com">Nav link</a></div>
        <div class="result"><a class="result__a" href="https://real.com">Real</a></div>
        </body></html>"#;
        let results = parse_ddg_html(html).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].url, "https://real.com");
    }

    #[test]
    fn ddg_missing_snippet_ok() {
        let html = r#"<html><body>
        <div class="result"><a class="result__a" href="https://example.com">Title</a></div>
        </body></html>"#;
        let results = parse_ddg_html(html).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].snippet, "");
    }

    #[test]
    fn ddg_snippet_with_nested_tags() {
        let html = r#"<html><body>
        <div class="result">
            <a class="result__a" href="https://example.com">Title</a>
            <a class="result__snippet"><b>Bold</b> text &amp; more</a>
        </div>
        </body></html>"#;
        let results = parse_ddg_html(html).unwrap();
        assert_eq!(results[0].snippet, "Bold text & more");
    }

    #[test]
    fn ddg_near_miss_classes_ignored() {
        let html = r#"<html><body>
        <div class="results">
            <a class="result__a" href="https://a.com">A</a>
        </div>
        <div class="result--more">
            <a class="result__a" href="https://b.com">B</a>
        </div>
        <div class="not-result">
            <a class="result__a" href="https://c.com">C</a>
        </div>
        <div class="result">
            <a class="result__a" href="https://real.com">Real</a>
        </div>
        </body></html>"#;
        let results = parse_ddg_html(html).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].url, "https://real.com");
    }

    #[test]
    fn ddg_adjacent_anchors() {
        let html = r#"<html><body>
        <div class="result">
            <a class="result__a" href="https://example.com">Title</a><a class="result__snippet">Snippet</a>
        </div>
        </body></html>"#;
        let results = parse_ddg_html(html).unwrap();
        assert_eq!(results[0].title, "Title");
        assert_eq!(results[0].snippet, "Snippet");
    }

    #[test]
    fn ddg_missing_closing_a_skips_result() {
        let html = r#"<html><body>
        <div class="result"><a class="result__a" href="https://bad.com">No closing
        <div class="result"><a class="result__a" href="https://good.com">Good</a></div>
        </body></html>"#;
        let results = parse_ddg_html(html).unwrap();
        // First result should be skipped (no </a>), second should work
        assert!(results.iter().any(|r| r.url == "https://good.com"));
    }

    #[test]
    fn ddg_duplicate_urls_deduplicated() {
        let html = make_result_html(&[
            ("result", "https://same.com", "First", "A"),
            ("result", "https://same.com", "Second", "B"),
        ]);
        let results = parse_ddg_html(&html).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].title, "First");
    }

    #[test]
    fn ddg_non_http_urls_filtered() {
        let html = make_result_html(&[
            ("result", "ftp://bad.com/file", "FTP", "Bad"),
            ("result", "https://good.com", "Good", "OK"),
        ]);
        let results = parse_ddg_html(&html).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].url, "https://good.com");
    }

    #[test]
    fn ddg_leading_non_title_link_skipped() {
        let html = r#"<html><body>
        <div class="result">
            <a href="https://icon.com/favicon.ico">Icon</a>
            <a class="result__a" href="https://real.com">Real Title</a>
        </div>
        </body></html>"#;
        let results = parse_ddg_html(html).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].url, "https://real.com");
        assert_eq!(results[0].title, "Real Title");
    }

    // --- Tavily/Brave parse tests (AC3, AC4) ---

    #[test]
    fn tavily_parse_normal() {
        let json = r#"{"results":[
            {"title":"Rust","url":"https://rust-lang.org","content":"Systems language"},
            {"title":"Go","url":"https://go.dev","content":"Fast"}
        ]}"#;
        let parsed: TavilyResponse = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.results.len(), 2);
        assert_eq!(parsed.results[0].title, "Rust");
    }

    #[test]
    fn tavily_parse_unexpected_shape() {
        let json = r#"{"unexpected":"data"}"#;
        let result: Result<TavilyResponse, _> = serde_json::from_str(json);
        assert!(result.is_err());
    }

    #[test]
    fn brave_parse_normal() {
        let json = r#"{"web":{"results":[
            {"title":"Rust","url":"https://rust-lang.org","description":"Systems lang"}
        ]}}"#;
        let parsed: BraveResponse = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.web.unwrap().results.len(), 1);
    }

    #[test]
    fn brave_parse_no_web_key() {
        let json = r#"{"web":null}"#;
        let parsed: BraveResponse = serde_json::from_str(json).unwrap();
        assert!(parsed.web.is_none());
    }

    // --- Backend selection (AC5) ---

    #[test]
    fn key_presence_empty_whitespace_is_absent() {
        // This tests the is_key_present logic — empty/whitespace = absent
        // chela#279: crate env lock, and TestEnvVar restores the variable on drop.
        let _lock = crate::test_env_lock();
        let _unset = crate::TestEnvVar::set("__TEST_KEY_PRESENCE", "");
        std::env::remove_var("__TEST_KEY_PRESENCE");
        assert!(!is_key_present("__TEST_KEY_PRESENCE"));
        std::env::set_var("__TEST_KEY_PRESENCE", "");
        assert!(!is_key_present("__TEST_KEY_PRESENCE"));
        std::env::set_var("__TEST_KEY_PRESENCE", "   ");
        assert!(!is_key_present("__TEST_KEY_PRESENCE"));
        std::env::set_var("__TEST_KEY_PRESENCE", "real-key");
        assert!(is_key_present("__TEST_KEY_PRESENCE"));
    }

    // --- Status classification ---

    #[test]
    fn status_200_ok() {
        assert!(classify_status(200, "tavily").is_ok());
    }

    #[test]
    fn status_202_ddg_terminal() {
        let err = classify_status(202, "ddg").unwrap_err();
        assert!(matches!(err, SearchError::Terminal(_)));
    }

    #[test]
    fn status_401_terminal() {
        let err = classify_status(401, "tavily").unwrap_err();
        assert!(matches!(err, SearchError::Terminal(_)));
    }

    #[test]
    fn status_429_transient() {
        let err = classify_status(429, "brave").unwrap_err();
        assert!(matches!(err, SearchError::Transient(_)));
    }

    #[test]
    fn status_500_transient() {
        let err = classify_status(500, "tavily").unwrap_err();
        assert!(matches!(err, SearchError::Transient(_)));
    }

    #[test]
    fn status_302_terminal() {
        let err = classify_status(302, "brave").unwrap_err();
        assert!(matches!(err, SearchError::Terminal(_)));
    }

    // --- Error sanitization (AC15) ---

    #[test]
    fn error_text_bounded() {
        let long = "x".repeat(1000);
        let sanitized = sanitize_error(&long);
        assert!(sanitized.len() <= MAX_ERROR_LEN + 4); // +4 for …
    }

    #[test]
    fn credentials_absent_from_classify_errors() {
        let err = classify_status(401, "tavily").unwrap_err();
        let msg = err.to_string();
        assert!(!msg.contains("Bearer"));
        assert!(!msg.contains("API_KEY"));
    }

    // --- Title/snippet bounds (AC11) ---

    #[test]
    fn truncate_unicode_safe() {
        let s = "hello world";
        assert_eq!(truncate_unicode(s, 5), "hello…");
        assert_eq!(truncate_unicode(s, 100), "hello world");
    }

    #[test]
    fn truncate_unicode_multibyte() {
        let s = "héllo wörld";
        let t = truncate_unicode(s, 5);
        assert!(t.len() <= 9); // 5 bytes + potential é split + …
        assert!(t.ends_with('…') || t == s);
    }

    // --- uddg decoder ---

    #[test]
    fn uddg_decodes_wrapper() {
        assert_eq!(
            decode_uddg("//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com&rut=abc"),
            "https://example.com"
        );
    }

    #[test]
    fn uddg_passthrough_normal_url() {
        assert_eq!(decode_uddg("https://example.com"), "https://example.com");
    }

    // --- Integration (AC2) ---

    #[test]
    #[ignore]
    fn live_ddg_search() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(search_ddg(
            "rust programming language",
            3,
            Endpoints::production().ddg,
        ));
        match result {
            Ok(results) => {
                eprintln!("[integration] DDG returned {} results", results.len());
                assert!(!results.is_empty());
            }
            Err(SearchError::Terminal(msg)) if msg.contains("challenge") => {
                eprintln!("[integration] DDG rate-limited (expected): {msg}");
            }
            Err(e) => panic!("unexpected error: {e}"),
        }
    }

    #[test]
    fn ddg_snippet_multibyte_no_closer() {
        let pad = format!("a{}", "é".repeat(1500));
        let html = format!(
            r#"<div class="result"><a class="result__a" href="https://example.com">Title</a><span class="result__snippet">{pad}</span></div>"#,
        );
        let results = parse_ddg_html(&html).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].title, "Title");
        assert!(!results[0].snippet.is_empty());
    }

    // Keep the port owned throughout the request. Serve an invalid HTTP header so the
    // failure has a known transport cause, rather than racing to connect to an unowned port.
    async fn broken_http() -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let serve = async {
                let (mut stream, _) = listener.accept().await.unwrap();
                assert_ne!(stream.read(&mut [0; 4096]).await.unwrap(), 0);
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\ninvalid header\r\n\r\n")
                    .await
                    .unwrap();
            };
            tokio::time::timeout(PER_BACKEND_TIMEOUT, serve)
                .await
                .expect("loopback server hung");
        });
        (base, server)
    }

    /// chela#452: a send error keeps its transport cause, not only "error sending request".
    #[tokio::test]
    async fn ddg_send_error_names_its_cause() {
        let (base, server) = broken_http().await;
        let endpoint = format!("{base}/html/");
        let Err(SearchError::Transient(text)) =
            tokio::time::timeout(PER_BACKEND_TIMEOUT, search_ddg("q", 3, &endpoint))
                .await
                .expect("search hung")
        else {
            panic!("an invalid response must be a transient error");
        };
        server.await.unwrap();
        assert!(text.starts_with("ddg: error sending request"), "{text}");
        assert!(text.contains("invalid HTTP header"), "{text}");
    }

    #[test]
    fn tavily_send_error_names_its_cause() {
        let _lock = crate::test_env_lock();
        let _key = crate::TestEnvVar::set("TAVILY_API_KEY", "made-up-test-key");
        cause_runtime().block_on(async {
            let (base, server) = broken_http().await;
            let endpoint = format!("{base}/search");
            let Err(SearchError::Transient(text)) =
                tokio::time::timeout(PER_BACKEND_TIMEOUT, search_tavily("q", 3, &endpoint))
                    .await
                    .expect("search hung")
            else {
                panic!("an invalid response must be a transient error");
            };
            server.await.unwrap();
            assert!(text.starts_with("tavily: error sending request"), "{text}");
            assert!(text.contains("invalid HTTP header"), "{text}");
        });
    }

    #[test]
    fn brave_send_error_names_its_cause() {
        let _lock = crate::test_env_lock();
        let _key = crate::TestEnvVar::set("BRAVE_SEARCH_API_KEY", "made-up-test-key");
        cause_runtime().block_on(async {
            let (base, server) = broken_http().await;
            let endpoint = format!("{base}/res/v1/web/search");
            let Err(SearchError::Transient(text)) =
                tokio::time::timeout(PER_BACKEND_TIMEOUT, search_brave("q", 3, &endpoint))
                    .await
                    .expect("search hung")
            else {
                panic!("an invalid response must be a transient error");
            };
            server.await.unwrap();
            assert!(text.starts_with("brave: error sending request"), "{text}");
            assert!(text.contains("invalid HTTP header"), "{text}");
        });
    }

    fn cause_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }
}
