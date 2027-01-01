//! MCP client — stdio and Streamable HTTP transports for a single MCP server.

use std::collections::HashMap;
use std::process::Stdio;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;

use crate::jsonrpc;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const PROTOCOL_VERSION: &str = "2025-03-26";
const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;

/// chela#517 B5: per-server held stderr tail for the quiet path.
const STDERR_HELD_LINES: usize = 20;
/// chela#517 B5: how many servers' tails are kept for failure dumps.
const STDERR_TAIL_SERVERS: usize = 8;
/// chela#517 B5: last-known stderr tails, consulted when an MCP call fails
/// so the failure path can show what the server said before dying. A Mutex
/// over a small deque; contended only at connect/shutdown.
static STDERR_TAILS: std::sync::Mutex<
    std::collections::VecDeque<(String, std::collections::VecDeque<String>)>,
> = std::sync::Mutex::new(std::collections::VecDeque::new());

/// chela#517 B5: on failure, surface the held stderr tail (quiet mode) as
/// part of the error — the diagnostics the gate kept back.
fn annotate_with_stderr_tail(server: &str, e: McpError) -> McpError {
    let tail = take_stderr_tail(server);
    if tail.is_empty() {
        return e;
    }
    let joined = tail.into_iter().take(5).collect::<Vec<_>>().join(" | ");
    McpError::Protocol(format!("[{e}] recent stderr: {joined}"))
}

/// chela#517 B5: drain the held stderr tail for `server` (quiet mode). Empty
/// when the server was verbose (lines were already streamed) or said nothing.
#[must_use]
pub fn take_stderr_tail(server: &str) -> Vec<String> {
    STDERR_TAILS
        .lock()
        .map(|mut tails| {
            if let Some(pos) = tails.iter().position(|(name, _)| name == server) {
                let (_, held) = tails.remove(pos).unwrap_or_default();
                held.into_iter().collect()
            } else {
                Vec::new()
            }
        })
        .unwrap_or_default()
}

/// chela#10 (decision B): the cap on one image, decoded: 5 MB.
pub const MAX_IMAGE_BYTES: usize = 5 * 1024 * 1024;
/// The longest base64 text a [`MAX_IMAGE_BYTES`] image needs; longer is refused unread.
const MAX_IMAGE_BASE64: usize = MAX_IMAGE_BYTES.div_ceil(3) * 4;
/// chela#10: the image types passed on.
const IMAGE_TYPES: [&str; 4] = ["image/png", "image/jpeg", "image/gif", "image/webp"];
/// chela#10 (review r616a M2): at most this many images are kept from one result; later
/// image blocks become a note without being read. Matches the per-request cap in
/// `chela_providers::types::MAX_REQUEST_IMAGES`.
pub const MAX_RESULT_IMAGES: usize = 20;

/// chela#10: a validated image of a tool result. `Debug` prints its placeholder only.
#[derive(Clone, PartialEq, Eq)]
pub struct McpImage {
    mime: &'static str,
    base64: String,
    decoded_len: usize,
}

impl McpImage {
    /// One of `image/png`, `image/jpeg`, `image/gif`, `image/webp`.
    #[must_use]
    pub fn mime(&self) -> &'static str {
        self.mime
    }

    /// Standard padded base64, at most [`MAX_IMAGE_BYTES`] decoded.
    #[must_use]
    pub fn base64(&self) -> &str {
        &self.base64
    }

    #[must_use]
    pub fn into_base64(self) -> String {
        self.base64
    }

    #[must_use]
    pub fn decoded_len(&self) -> usize {
        self.decoded_len
    }

    /// `[image: png, N bytes]`: the image's stand-in in the result text.
    #[must_use]
    pub fn placeholder(&self) -> String {
        format!(
            "[image: {}, {} bytes]",
            &self.mime["image/".len()..],
            self.decoded_len
        )
    }
}

impl std::fmt::Debug for McpImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.placeholder())
    }
}

/// chela#10: a tool result: its text (an image's placeholder where it stood) and images.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct McpToolOutput {
    pub text: String,
    pub images: Vec<McpImage>,
}

/// chela#10: parse an untrusted `tools/call` result. One flat pass over `content`, no
/// recursion and no serde walk of a block's values; an image is checked by
/// [`validate_image`] before anything is kept, and one that fails becomes a text note.
pub fn parse_tool_result(result: Value) -> Result<McpToolOutput, McpError> {
    let parse_error = |what: &str| McpError::ToolCall(format!("result parse error: {what}"));
    let Value::Object(mut result) = result else {
        return Err(parse_error("result is not an object"));
    };
    let is_error = match result.get("isError") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(_) => return Err(parse_error("isError is not a boolean")),
    };
    let Some(Value::Array(content)) = result.remove("content") else {
        return Err(parse_error("missing content array"));
    };
    let mut parts = Vec::new();
    let mut images = Vec::new();
    for block in content {
        let Value::Object(mut block) = block else {
            return Err(parse_error("content block is not an object"));
        };
        match block.get("type").and_then(Value::as_str) {
            Some("text") => match block.remove("text") {
                Some(Value::String(text)) => parts.push(text),
                _ => return Err(parse_error("text block without a string text")),
            },
            Some("image") => {
                let data = match block.remove("data") {
                    Some(Value::String(data)) => data,
                    _ => String::new(),
                };
                let mime = block.get("mimeType").and_then(Value::as_str);
                let checked = if images.len() == MAX_RESULT_IMAGES {
                    Err("more than 20 images in one result")
                } else {
                    validate_image(mime, &data)
                };
                match checked {
                    Ok((mime, decoded_len)) => {
                        let image = McpImage {
                            mime,
                            base64: data,
                            decoded_len,
                        };
                        parts.push(image.placeholder());
                        images.push(image);
                    }
                    Err(reason) => parts.push(format!("[image omitted: {reason}]")),
                }
            }
            Some(_) => {}
            None => return Err(parse_error("content block without a type")),
        }
    }
    let text = parts.join("\n");
    if is_error {
        return Err(McpError::ToolCall(text));
    }
    Ok(McpToolOutput { text, images })
}

/// chela#10: check an untrusted image without decoding it into memory. The base64 length is
/// capped first, then each character is checked and the decoded size computed from the
/// length; only the first 18 bytes are decoded (on the stack) to check the type's header
/// ([`header_fits`]), so a provider never receives bytes that contradict their declared
/// type. The reason never echoes the input.
fn validate_image(mime: Option<&str>, data: &str) -> Result<(&'static str, usize), &'static str> {
    let Some(&mime) = mime.and_then(|mime| {
        IMAGE_TYPES
            .iter()
            .find(|known| known.eq_ignore_ascii_case(mime))
    }) else {
        return Err("type not allowed (png, jpeg, gif or webp only)");
    };
    if data.len() > MAX_IMAGE_BASE64 {
        return Err("larger than the 5 MB image cap");
    }
    let bytes = data.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err("not valid base64");
    }
    let padding = bytes.iter().rev().take_while(|&&b| b == b'=').count();
    if padding > 2
        || !bytes[..bytes.len() - padding]
            .iter()
            .all(|&b| sextet(b).is_some())
    {
        return Err("not valid base64");
    }
    let decoded_len = bytes.len() / 4 * 3 - padding;
    if decoded_len > MAX_IMAGE_BYTES {
        return Err("larger than the 5 MB image cap");
    }
    let mut head = [0u8; 18];
    for (quad, out) in bytes
        .as_chunks::<4>()
        .0
        .iter()
        .zip(head.as_chunks_mut::<3>().0)
    {
        let word = quad.iter().fold(0u32, |acc, &b| {
            (acc << 6) | u32::from(sextet(b).unwrap_or(0))
        });
        out.copy_from_slice(&word.to_be_bytes()[1..]);
    }
    if !header_fits(mime, &head[..decoded_len.min(head.len())], decoded_len) {
        return Err("bytes do not match the declared type");
    }
    Ok((mime, decoded_len))
}

/// chela#10 (review M3): the signature plus a minimal structure a provider can decode: PNG
/// with a 13-byte IHDR chunk first, JPEG SOI followed by a marker, GIF with its logical
/// screen descriptor, WebP whose RIFF size matches the data.
fn header_fits(mime: &str, head: &[u8], len: usize) -> bool {
    match mime {
        "image/png" => len >= 33 && head.starts_with(b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR"),
        "image/jpeg" => {
            head.starts_with(b"\xff\xd8\xff")
                && head.get(3).is_some_and(|m| (0xc0..0xff).contains(m))
        }
        "image/gif" => len >= 13 && (head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a")),
        "image/webp" => {
            let riff = head
                .get(4..8)
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
            len >= 20
                && head.starts_with(b"RIFF")
                && head.get(8..12) == Some(b"WEBP".as_slice())
                && riff.and_then(|n| usize::try_from(n).ok()) == Some(len - 8)
        }
        _ => false,
    }
}

/// One standard-alphabet base64 character's value.
fn sextet(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod image_tests {
    use super::*;

    /// A 33-byte PNG: signature and a 1x1 IHDR chunk.
    const PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ";

    fn image(mime: &str, data: &str) -> Value {
        json!({"type": "image", "mimeType": mime, "data": data})
    }

    fn parse(blocks: Vec<Value>) -> Result<McpToolOutput, McpError> {
        parse_tool_result(json!({ "content": blocks }))
    }

    /// Standard base64 of `bytes`, written here so the tests need no crate.
    fn b64(bytes: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let word = chunk
                .iter()
                .enumerate()
                .fold(0u32, |acc, (i, &b)| acc | u32::from(b) << (16 - 8 * i));
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(char::from(ALPHABET[(word >> (18 - 6 * i) & 63) as usize]));
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    #[test]
    fn a_valid_image_is_kept_and_its_placeholder_stands_in_the_text() {
        let out = parse(vec![
            json!({"type": "text", "text": "shot:"}),
            image("image/png", PNG),
        ])
        .unwrap();
        assert_eq!(out.text, "shot:\n[image: png, 33 bytes]");
        assert_eq!(out.images.len(), 1);
        assert_eq!(out.images[0].base64(), PNG);
        assert_eq!(out.images[0].mime(), "image/png");
        assert_eq!(format!("{:?}", out.images[0]), "[image: png, 33 bytes]");
    }

    /// The 33-byte PNG decoded.
    fn png_bytes() -> Vec<u8> {
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
        png.extend_from_slice(&[
            0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0, 0x1f, 0x15, 0xc4, 0x89,
        ]);
        png
    }

    /// A WebP of `len` bytes whose RIFF size is `riff`.
    fn webp(len: usize, riff: u32) -> Vec<u8> {
        let mut webp = b"RIFF".to_vec();
        webp.extend_from_slice(&riff.to_le_bytes());
        webp.extend_from_slice(b"WEBPVP8 ");
        webp.resize(len, 0);
        webp
    }

    #[test]
    fn every_allowed_type_passes_with_its_signature() {
        assert_eq!(b64(&png_bytes()), PNG);
        for (mime, bytes) in [
            ("image/png", png_bytes()),
            ("IMAGE/JPEG", b"\xff\xd8\xff\xe0".to_vec()),
            ("image/gif", b"GIF89a\x01\0\x01\0\0\0\0".to_vec()),
            ("image/gif", b"GIF87a\x01\0\x01\0\0\0\0".to_vec()),
            ("image/webp", webp(20, 12)),
        ] {
            let out = parse(vec![image(mime, &b64(&bytes))]).unwrap();
            assert_eq!(out.images.len(), 1, "{mime}: {}", out.text);
            assert_eq!(out.images[0].decoded_len(), bytes.len());
        }
    }

    #[test]
    fn a_rejected_image_is_a_fixed_note_that_never_echoes_its_input() {
        let png_as_jpeg = image("image/jpeg", PNG);
        let mut ihdx = png_bytes();
        ihdx[15] = b'X';
        let riff_not_webp = image("image/webp", &b64(b"RIFF\0\0\0\0WAVEfmt "));
        for (block, reason) in [
            (image("image/svg+xml", PNG), "type not allowed"),
            (json!({"type": "image", "data": PNG}), "type not allowed"),
            (image("image/png<script>", PNG), "type not allowed"),
            (image("image/png", ""), "not valid base64"),
            (image("image/png", "iVBORw0KGgo"), "not valid base64"),
            (image("image/png", "iVBO=w0K"), "not valid base64"),
            (image("image/png", "iV==="), "not valid base64"),
            (image("image/png", "A==="), "not valid base64"),
            (image("image/png", "iVBORw0K Ggo="), "not valid base64"),
            (image("image/png", "iVBORw0KGgo-AAA"), "not valid base64"),
            (
                json!({"type": "image", "mimeType": "image/png", "data": 7}),
                "not valid base64",
            ),
            (png_as_jpeg, "bytes do not match"),
            // Review r616a/b M3: a signature alone is not a decodable image.
            (
                image("image/png", &b64(&png_bytes()[..32])),
                "bytes do not match",
            ),
            (image("image/png", &b64(&ihdx)), "bytes do not match"),
            (
                image("image/jpeg", &b64(b"\xff\xd8\xff")),
                "bytes do not match",
            ),
            (
                image("image/jpeg", &b64(b"\xff\xd8\xff\x00")),
                "bytes do not match",
            ),
            (
                image("image/gif", &b64(b"GIF89a\x01\0\x01\0\0\0")),
                "bytes do not match",
            ),
            (
                image("image/gif", &b64(b"GIF88a\x01\0\x01\0\0\0\0")),
                "bytes do not match",
            ),
            (
                image("image/webp", &b64(&webp(20, 13))),
                "bytes do not match",
            ),
            (
                image("image/webp", &b64(&webp(19, 11))),
                "bytes do not match",
            ),
            // Review r616b L1: a bad first character is a base64 error, not a type error.
            (
                image("image/png", &format!("!{}", &PNG[1..])),
                "not valid base64",
            ),
            (
                image("image/png", &format!("{}!{}", &PNG[..20], &PNG[21..])),
                "not valid base64",
            ),
            (riff_not_webp, "bytes do not match"),
            (image("image/png", &b64(b"\x89PN")), "bytes do not match"),
        ] {
            let out = parse(vec![block.clone()]).unwrap();
            assert!(out.images.is_empty(), "{block}");
            assert!(
                out.text.starts_with("[image omitted: ") && out.text.contains(reason),
                "{block}: {}",
                out.text
            );
            assert!(!out.text.contains("script") && !out.text.contains("svg"));
        }
    }

    #[test]
    fn the_cap_is_on_decoded_bytes_and_the_base64_length_is_checked_first() {
        let mut at_cap = png_bytes();
        at_cap.resize(MAX_IMAGE_BYTES, 0);
        let out = parse(vec![image("image/png", &b64(&at_cap))]).unwrap();
        assert_eq!(out.images[0].decoded_len(), MAX_IMAGE_BYTES);

        at_cap.push(0);
        let over = b64(&at_cap);
        assert!(
            over.len() <= MAX_IMAGE_BASE64,
            "one byte over still fits the base64 cap"
        );
        let out = parse(vec![image("image/png", &over)]).unwrap();
        assert!(out.images.is_empty());
        assert!(out.text.contains("5 MB"), "{}", out.text);

        // Too long to be an image at all: refused on its length, characters never scanned.
        let long = "!".repeat(MAX_IMAGE_BASE64 + 4);
        assert_eq!(
            validate_image(Some("image/png"), &long),
            Err("larger than the 5 MB image cap")
        );
    }

    /// Review r616a M2: one result keeps at most 20 images; the rest are notes, never read.
    #[test]
    fn one_result_keeps_at_most_twenty_images() {
        let mut blocks: Vec<Value> = (0..MAX_RESULT_IMAGES)
            .map(|_| image("image/png", PNG))
            .collect();
        blocks.push(image("image/png", PNG));
        blocks.push(image("image/svg+xml", "!"));
        let out = parse(blocks).unwrap();
        assert_eq!(out.images.len(), MAX_RESULT_IMAGES);
        let notes: Vec<&str> = out.text.lines().skip(MAX_RESULT_IMAGES).collect();
        assert_eq!(
            notes, ["[image omitted: more than 20 images in one result]"; 2],
            "checked before validation: even an invalid one gets the count note"
        );
    }

    #[test]
    fn an_error_result_returns_its_text_and_no_images() {
        let err = parse_tool_result(json!({
            "content": [{"type": "text", "text": "failed"}, image("image/png", PNG)],
            "isError": true
        }))
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "mcp tool call: failed\n[image: png, 33 bytes]"
        );
    }

    #[test]
    fn malformed_results_are_errors_as_before() {
        for result in [
            json!([]),
            json!({}),
            json!({"content": "x"}),
            json!({"content": [], "isError": "yes"}),
            json!({"content": [7]}),
            json!({"content": [{"text": "no type"}]}),
            json!({"content": [{"type": "text"}]}),
        ] {
            assert!(parse_tool_result(result.clone()).is_err(), "{result}");
        }
        let out = parse(vec![json!({"type": "resource", "x": 1})]).unwrap();
        assert_eq!(out, McpToolOutput::default());
    }

    /// Robustness rule: random text into every field the parser reads never panics.
    #[test]
    fn random_utf8_never_panics() {
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..2_000 {
            let len = (next() % 40) as usize;
            let text: String = (0..len)
                .filter_map(|_| char::from_u32((next() % 0x11_0000) as u32))
                .collect();
            let pick =
                |n: u64| ["image/png", "image/webp", "image/gif", "image/jpeg"][n as usize % 4];
            let mime = pick(next());
            let _ = parse(vec![image(mime, &text), image(&text, PNG)]);
            let _ = validate_image(Some(mime), &text);
            if let Ok(value) = serde_json::from_str::<Value>(&text) {
                let _ = parse_tool_result(value);
            }
            let ascii: String = text
                .chars()
                .map(|c| char::from(b'+' + (c as u32 % 80) as u8))
                .collect();
            let _ = validate_image(Some(mime), &ascii);
        }
    }

    /// Robustness rule: the deepest input the transport can parse (serde_json stops at 128
    /// levels) runs, and is dropped, on a 256 KiB thread.
    #[test]
    fn the_deepest_input_returns_on_a_small_stack() {
        let nested = format!("{}{}", "[".repeat(120), "]".repeat(120));
        let line = format!(
            r#"{{"content":[{{"type":"image","mimeType":"image/png","data":{nested},"x":{nested}}},{{"type":"other","y":{nested}}}]}}"#
        );
        let handle = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || {
                let value: Value = serde_json::from_str(&line).unwrap();
                parse_tool_result(value).map(|out| out.text)
            })
            .unwrap();
        let text = handle.join().expect("no stack overflow").unwrap();
        assert!(text.contains("not valid base64"), "{text}");
    }
}

#[derive(Debug)]
pub enum McpError {
    Spawn(String),
    Io(std::io::Error),
    Protocol(String),
    Timeout,
    ToolCall(String),
    ToolName(String),
}

impl McpError {
    fn mask_endpoint(self, url: &str) -> Self {
        match self {
            Self::Protocol(text) => Self::Protocol(mask_mcp_http_url(url, &text)),
            Self::ToolCall(text) => Self::ToolCall(mask_mcp_http_url(url, &text)),
            Self::Io(error) => Self::Io(std::io::Error::new(
                error.kind(),
                mask_mcp_http_url(url, &error.to_string()),
            )),
            error => error,
        }
    }
}

impl std::fmt::Display for McpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Spawn(msg) => write!(f, "mcp spawn: {msg}"),
            Self::Io(err) => write!(f, "mcp io: {err}"),
            Self::Protocol(msg) => write!(f, "mcp protocol: {msg}"),
            Self::Timeout => write!(f, "mcp timeout"),
            Self::ToolCall(msg) => write!(f, "mcp tool call: {msg}"),
            Self::ToolName(msg) => write!(f, "mcp tool name: {msg}"),
        }
    }
}

impl std::error::Error for McpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for McpError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Tool definition discovered from an MCP server.
#[derive(Debug, Clone)]
pub struct McpToolDef {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

/// Configuration for connecting to an MCP server.
///
/// Exactly one of `command` (stdio transport) or `url` (Streamable HTTP
/// transport, chela#516) must be set; the kernel config layer enforces the XOR.
#[derive(Debug, Clone)]
pub struct McpServerConfig {
    pub command: Option<String>,
    pub url: Option<String>,
    pub auth_token: Option<String>,
    pub args: Vec<String>,
    pub env: HashMap<String, String>,
    pub cwd: Option<String>,
    pub timeout_secs: Option<u64>,
    /// chela#517 B5: stream the server's stderr lines live. When false (the
    /// default), lines are held in a bounded buffer and dumped only when the
    /// connection breaks — noise-free in the common case, diagnostics kept
    /// for the failure case.
    pub verbose: bool,
}

/// Controls whether the client emits or retains server diagnostics.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum McpDiagnostics {
    #[default]
    Normal,
    /// Discard child stderr and suppress client diagnostics. Returned errors hide only the
    /// configured HTTP endpoint; callers must not display them in a secret-free UI.
    Silent,
}

impl McpDiagnostics {
    fn enabled(self) -> bool {
        self == Self::Normal
    }

    fn log(self, args: std::fmt::Arguments<'_>) {
        self.diag(args, false);
    }

    fn diag(self, args: std::fmt::Arguments<'_>, best_effort: bool) {
        if !self.enabled() {
            return;
        }
        #[cfg(test)]
        TEST_DIAGNOSTICS.with(|lines| lines.borrow_mut().push(args.to_string()));
        if best_effort {
            // A drop may run while unwinding: never panic on a write error.
            use std::io::Write as _;
            let _ = writeln!(
                chela_transport::scrub::FinalMaskWriter::new(std::io::stderr()),
                "{args}"
            );
        } else {
            chela_transport::feprintln!("{args}");
        }
    }
}

#[cfg(test)]
thread_local! {
    static TEST_DIAGNOSTICS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
fn take_test_diagnostics() -> Vec<String> {
    TEST_DIAGNOSTICS.with(|lines| std::mem::take(&mut *lines.borrow_mut()))
}

/// Stdio transport state: the spawned child and its piped streams.
struct StdioIo {
    child: Child,
    stdin: tokio::io::BufWriter<tokio::process::ChildStdin>,
    stdout: BufReader<tokio::process::ChildStdout>,
    #[allow(dead_code)]
    stderr_task: Option<JoinHandle<()>>,
    /// chela#1126: registers the server's process group with the forced-exit sweep until
    /// the connection is dropped.
    _group: chela_policy::process_registry::TrackedGroup,
}

/// Streamable HTTP transport state (chela#516).
struct HttpIo {
    url: String,
    client: reqwest::Client,
    auth_token: Option<String>,
    /// Session id from the initialize response, echoed as `Mcp-Session-Id`.
    session_id: Option<String>,
}

/// Transport for a single MCP server connection. Boxed: `StdioIo` carries
/// large piped-stream handles that would inflate every `Http` variant too.
enum Transport {
    Stdio(Box<StdioIo>),
    Http(HttpIo),
}

/// Client for a single MCP server over either transport.
pub struct McpClient {
    name: String,
    transport: Transport,
    tools: Vec<McpToolDef>,
    request_id: u64,
    timeout: Duration,
    broken: bool,
    diagnostics: McpDiagnostics,
}

impl McpClient {
    /// Connect to an MCP server with normal diagnostics.
    pub async fn connect(name: &str, config: &McpServerConfig) -> Result<Self, McpError> {
        Self::connect_with(name, config, McpDiagnostics::default()).await
    }

    /// Connect with the given diagnostics policy, initialize, and discover tools.
    pub async fn connect_with(
        name: &str,
        config: &McpServerConfig,
        diagnostics: McpDiagnostics,
    ) -> Result<Self, McpError> {
        let transport = match (&config.url, &config.command) {
            (Some(url), None) => {
                Transport::Http(HttpIo::new(url.clone(), config.auth_token.clone())?)
            }
            (None, Some(command)) => Transport::Stdio(Box::new(
                StdioIo::spawn(name, config, command, diagnostics).await?,
            )),
            _ => {
                return Err(McpError::Protocol(
                    "exactly one of url or command must be set".into(),
                ));
            }
        };
        let timeout = config
            .timeout_secs
            .map(Duration::from_secs)
            .unwrap_or(DEFAULT_TIMEOUT);

        let mut client = Self {
            name: name.to_string(),
            transport,
            tools: Vec::new(),
            request_id: 0,
            timeout,
            broken: false,
            diagnostics,
        };

        client.handshake().await?;
        client.tools = client.discover_tools().await?;

        Ok(client)
    }
}

/// Wait for in-flight process group registrations and sweep before exiting.
pub use chela_policy::process_registry::sweep_for_exit;

#[cfg(test)]
thread_local! {
    /// Server spawns attempted on this thread (pre-spawn gate test).
    static MCP_SPAWNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl StdioIo {
    /// Spawn the child process and take its piped streams.
    async fn spawn(
        name: &str,
        config: &McpServerConfig,
        command: &str,
        diagnostics: McpDiagnostics,
    ) -> Result<Self, McpError> {
        Self::spawn_if(
            chela_policy::process_registry::process_tree_supervision_supported(),
            name,
            config,
            command,
            diagnostics,
        )
        .await
    }

    /// chela#1178 T4: refuses before the spawn when the OS cannot supervise the process
    /// tree, so no server runs outside the group tracking that reaps it.
    async fn spawn_if(
        supported: bool,
        name: &str,
        config: &McpServerConfig,
        command: &str,
        diagnostics: McpDiagnostics,
    ) -> Result<Self, McpError> {
        if !supported {
            return Err(McpError::Spawn(format!(
                "failed to start '{command}': process-tree supervision is unsupported on this OS"
            )));
        }
        let mut cmd = Command::new(command);
        cmd.args(&config.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(if diagnostics.enabled() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .kill_on_drop(true);

        if let Some(cwd) = &config.cwd {
            cmd.current_dir(cwd);
        }
        // chela#893: the shared hardening (startup-injection scrub, empty signal mask), then
        // chela#1300: provider and search keys (`CREDENTIAL_ENV_KEYS`, `ANTHROPIC_*`, and the
        // `*_API_KEY`/`*_ACCESS_TOKEN`/`*_AUTH_TOKEN`/`*_SECRET_KEY` families) are removed.
        // Both run first, so an operator's own `env` entry (applied below) still reaches the
        // server: a server that needs a key lists it in its `env`.
        chela_policy::child_env::harden_std(cmd.as_std_mut());
        chela_policy::child_env::scrub_credentials_std(cmd.as_std_mut());
        chela_policy::child_env::scrub_credential_families_std(cmd.as_std_mut());
        for (k, v) in &config.env {
            cmd.env(k, v);
        }

        // chela#1126: the group is registered below with `chela_policy::process_registry`
        // (the tracker `chela_providers::process_group` re-exports), so a forced exit
        // signals the whole tree (TERM then KILL on the one-shot path) and not only the
        // leader `kill_on_drop` reaches.
        #[cfg(unix)]
        cmd.process_group(0);

        #[cfg(test)]
        MCP_SPAWNS.with(|n| n.set(n.get() + 1));
        // chela#372: spawn and registration happen under `SPAWN_GATE`, which
        // [`sweep_for_exit`] also takes, so an exit sweep never runs between them.
        let (mut child, group) = {
            let _gate = chela_policy::process_registry::begin_group_spawn()
                .map_err(|error| McpError::Spawn(error.to_string()))?;
            let child = cmd
                .spawn()
                .map_err(|e| McpError::Spawn(format!("failed to start '{command}': {e}")))?;
            chela_policy::process_registry::seam("mcp-spawned");
            // Refused once shutdown has begun: the registration SIGKILLs the group, and the
            // dropped `child` (kill_on_drop) reaps the leader.
            let group = child
                .id()
                .ok_or_else(|| McpError::Spawn("server exited before it could be tracked".into()))
                .and_then(|pid| {
                    chela_policy::process_registry::TrackedGroup::new(pid)
                        .map_err(|e| McpError::Spawn(format!("failed to start '{command}': {e}")))
                });
            (child, group?)
        };

        let child_stdin = child
            .stdin
            .take()
            .ok_or_else(|| McpError::Spawn("stdin not captured".into()))?;
        let child_stdout = child
            .stdout
            .take()
            .ok_or_else(|| McpError::Spawn("stdout not captured".into()))?;
        let stderr_task = if diagnostics.enabled() {
            let child_stderr = child
                .stderr
                .take()
                .ok_or_else(|| McpError::Spawn("stderr not captured".into()))?;
            Some(Self::capture_stderr(
                name.to_string(),
                config.verbose,
                child_stderr,
                diagnostics,
            ))
        } else {
            None
        };

        Ok(Self {
            child,
            stdin: tokio::io::BufWriter::new(child_stdin),
            stdout: BufReader::new(child_stdout),
            stderr_task,
            _group: group,
        })
    }

    fn capture_stderr(
        server_name: String,
        verbose: bool,
        child_stderr: tokio::process::ChildStderr,
        diagnostics: McpDiagnostics,
    ) -> JoinHandle<()> {
        // chela#517 B5: verbose streams live; quiet holds a bounded tail for
        // the failure path.
        tokio::spawn(async move {
            let reader = BufReader::new(child_stderr);
            let mut lines = reader.lines();
            let mut held: std::collections::VecDeque<String> =
                std::collections::VecDeque::with_capacity(STDERR_HELD_LINES);
            loop {
                match lines.next_line().await {
                    Ok(Some(line)) => {
                        if line.len() > MAX_LINE_BYTES {
                            let note = format!("line too long ({} bytes), truncated", line.len());
                            if verbose {
                                diagnostics.log(format_args!("[mcp:{server_name}:stderr] {note}"));
                            } else {
                                held.push_back(note);
                                if held.len() > STDERR_HELD_LINES {
                                    held.pop_front();
                                }
                            }
                            continue;
                        }
                        if verbose {
                            diagnostics.log(format_args!("[mcp:{server_name}:stderr] {line}"));
                        } else {
                            held.push_back(line);
                            if held.len() > STDERR_HELD_LINES {
                                held.pop_front();
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        held.push_back(format!("read error: {e}"));
                        break;
                    }
                }
            }
            // chela#517 B5: stream EOF alone is a NORMAL shutdown — dumping
            // the held tail on every clean exit would be exactly the noise
            // this change removes. The dump happens on the FAILURE path only,
            // via `take_stderr_tail` when a call errors.
            if !verbose && !held.is_empty() {
                if let Ok(mut tails) = STDERR_TAILS.lock() {
                    if tails.len() >= STDERR_TAIL_SERVERS {
                        tails.pop_front();
                    }
                    tails.push_back((server_name.clone(), held));
                }
            }
        })
    }
}

impl McpClient {
    /// Full MCP initialize handshake.
    async fn handshake(&mut self) -> Result<(), McpError> {
        let init_params = json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {
                "roots": { "listChanged": false }
            },
            "clientInfo": {
                "name": "chela",
                "version": chela_policy::BUILD_VERSION
            }
        });

        let resp = self.send_request("initialize", Some(init_params)).await?;

        if let Some(err) = resp.error {
            return Err(McpError::Protocol(format!("initialize failed: {err}")));
        }

        self.send_notification("notifications/initialized", None)
            .await?;

        Ok(())
    }

    /// Discover tools via `tools/list`.
    async fn discover_tools(&mut self) -> Result<Vec<McpToolDef>, McpError> {
        let resp = self.send_request("tools/list", None).await?;

        if let Some(err) = resp.error {
            return Err(McpError::Protocol(format!("tools/list failed: {err}")));
        }

        let result = resp
            .result
            .ok_or_else(|| McpError::Protocol("tools/list returned no result".into()))?;

        #[derive(Deserialize)]
        struct ToolsResult {
            tools: Vec<RawTool>,
        }
        #[derive(Deserialize)]
        struct RawTool {
            name: String,
            #[serde(default)]
            description: Option<String>,
            #[serde(default, rename = "inputSchema")]
            input_schema: Option<Value>,
        }

        let parsed: ToolsResult = serde_json::from_value(result).map_err(|e| {
            self.mask_error(McpError::Protocol(format!("tools/list parse error: {e}")))
        })?;

        Ok(parsed
            .tools
            .into_iter()
            .map(|t| McpToolDef {
                name: t.name,
                description: t.description.unwrap_or_default(),
                input_schema: t.input_schema.unwrap_or_else(|| json!({"type": "object"})),
            })
            .collect())
    }

    /// Call a tool on this server. Text only: each image is its placeholder in the text.
    pub async fn call_tool(
        &mut self,
        tool_name: &str,
        arguments: &str,
    ) -> Result<String, McpError> {
        Ok(self.call_tool_content(tool_name, arguments).await?.text)
    }

    /// chela#10: [`Self::call_tool`] that also returns the result's validated images.
    pub async fn call_tool_content(
        &mut self,
        tool_name: &str,
        arguments: &str,
    ) -> Result<McpToolOutput, McpError> {
        if self.broken {
            return Err(McpError::Protocol(format!(
                "server '{}' connection is broken after a previous write failure",
                self.name
            )));
        }
        let args: Value = serde_json::from_str(arguments)
            .map_err(|e| McpError::ToolCall(format!("invalid JSON arguments: {e}")))?;

        let params = json!({
            "name": tool_name,
            "arguments": args
        });

        let resp = self.send_request("tools/call", Some(params)).await?;

        if let Some(err) = resp.error {
            return Err(McpError::ToolCall(format!("{err}")));
        }

        let result = resp
            .result
            .ok_or_else(|| McpError::ToolCall("no result returned".into()))?;
        parse_tool_result(result).map_err(|e| self.mask_error(e))
    }

    /// An error with text from the server, without the configured endpoint of an HTTP server.
    fn mask_error(&self, error: McpError) -> McpError {
        match &self.transport {
            Transport::Http(io) => error.mask_endpoint(&io.url),
            Transport::Stdio(_) => error,
        }
    }

    /// Discovered tool definitions.
    pub fn tools(&self) -> &[McpToolDef] {
        &self.tools
    }

    /// Server name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Send a JSON-RPC request and wait for the matching response.
    async fn send_request(
        &mut self,
        method: &str,
        params: Option<Value>,
    ) -> Result<jsonrpc::Response, McpError> {
        self.request_id += 1;
        let id = self.request_id;
        let req = jsonrpc::Request::new(id, method, params);
        let diagnostics = self.diagnostics;

        let outcome = match &mut self.transport {
            Transport::Stdio(io) => {
                let mut line = serde_json::to_string(&req)
                    .map_err(|e| McpError::Protocol(format!("serialize error: {e}")))?;
                line.push('\n');
                let name = self.name.clone();
                tokio::time::timeout(self.timeout, async move {
                    io.stdin.write_all(line.as_bytes()).await?;
                    io.stdin.flush().await?;
                    read_stdio_response(&name, &mut io.stdout, id, diagnostics).await
                })
                .await
            }
            Transport::Http(io) => {
                let name = self.name.clone();
                let timeout = self.timeout;
                tokio::time::timeout(timeout, io.send_request(&name, &req, diagnostics)).await
            }
        };

        match outcome {
            Ok(Ok(mut resp)) => {
                if let (Transport::Http(io), Some(error)) = (&self.transport, &mut resp.error) {
                    error.message = mask_mcp_http_url(&io.url, &error.message);
                }
                Ok(resp)
            }
            Ok(Err(e)) => {
                self.broken = true;
                // chela#517 B5: failure path — surface whatever the server
                // said on stderr before failing (quiet mode held it back).
                if let Transport::Http(io) = &self.transport {
                    Err(e.mask_endpoint(&io.url))
                } else if diagnostics.enabled() {
                    Err(annotate_with_stderr_tail(&self.name, e))
                } else {
                    Err(e)
                }
            }
            Err(_) => {
                self.broken = true;
                Err(McpError::Timeout)
            }
        }
    }

    /// Send a JSON-RPC notification (no response expected).
    async fn send_notification(
        &mut self,
        method: &str,
        params: Option<Value>,
    ) -> Result<(), McpError> {
        let notif = jsonrpc::Notification::new(method, params);

        let outcome = match &mut self.transport {
            Transport::Stdio(io) => {
                let mut line = serde_json::to_string(&notif)
                    .map_err(|e| McpError::Protocol(format!("serialize error: {e}")))?;
                line.push('\n');
                tokio::time::timeout(self.timeout, async {
                    io.stdin.write_all(line.as_bytes()).await?;
                    io.stdin.flush().await?;
                    Ok::<(), McpError>(())
                })
                .await
            }
            Transport::Http(io) => {
                let name = self.name.clone();
                let timeout = self.timeout;
                tokio::time::timeout(timeout, io.send_notification(&name, &notif)).await
            }
        };

        match outcome {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                self.broken = true;
                Err(self.mask_error(e))
            }
            Err(_) => {
                self.broken = true;
                Err(McpError::Timeout)
            }
        }
    }

    /// Send shutdown notification. Called before drop.
    pub async fn shutdown(&mut self) {
        if let Err(e) = self.send_notification("shutdown", None).await {
            self.diagnostics.log(format_args!(
                "[mcp:{}:shutdown] failed to notify: {e}",
                self.name
            ));
        }
    }
}

/// Read lines from a stdio server until we find a response matching `expected_id`.
/// Server notifications are logged and skipped.
///
/// Note: `read_line` allocates fully before the MAX_LINE_BYTES check.
/// The outer `tokio::time::timeout` in `send_request` bounds the damage
/// window. A truly bounded reader (fill_buf/consume loop) is deferred.
async fn read_stdio_response(
    server_name: &str,
    stdout: &mut BufReader<tokio::process::ChildStdout>,
    expected_id: u64,
    diagnostics: McpDiagnostics,
) -> Result<jsonrpc::Response, McpError> {
    let mut buf = String::new();
    loop {
        buf.clear();
        let n = stdout.read_line(&mut buf).await?;
        if n == 0 {
            return Err(McpError::Protocol(
                "server closed stdout before responding".into(),
            ));
        }
        if buf.len() > MAX_LINE_BYTES {
            return Err(McpError::Protocol(format!(
                "server sent line exceeding {} bytes",
                MAX_LINE_BYTES
            )));
        }

        let trimmed = buf.trim();
        if trimmed.is_empty() {
            continue;
        }

        let resp: jsonrpc::Response = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                diagnostics.log(format_args!(
                    "[mcp:{server_name}:parse-error] {e}: {trimmed}"
                ));
                continue;
            }
        };

        if resp.is_notification() {
            diagnostics.log(format_args!("[mcp:{server_name}:notification] {trimmed}"));
            continue;
        }

        if resp.id == Some(expected_id) {
            return Ok(resp);
        }

        diagnostics.log(format_args!(
            "[mcp:{server_name}:stale-response] expected id {expected_id}, got {:?}",
            resp.id
        ));
    }
}

impl HttpIo {
    fn new(url: String, auth_token: Option<String>) -> Result<Self, McpError> {
        let client = crate::tls::client_builder()
            .referer(false)
            .build()
            .map_err(|e| McpError::Spawn(format!("failed to build HTTP client: {e}")))?;
        Ok(Self {
            url,
            client,
            auth_token,
            session_id: None,
        })
    }

    /// POST a JSON-RPC request; parse a plain JSON body or an SSE stream and
    /// return the first response whose id matches. The session header is
    /// captured from the initialize response and echoed thereafter.
    async fn send_request(
        &mut self,
        server_name: &str,
        req: &jsonrpc::Request,
        diagnostics: McpDiagnostics,
    ) -> Result<jsonrpc::Response, McpError> {
        let mut request = self
            .client
            .post(&self.url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .json(req);
        if let Some(token) = &self.auth_token {
            request = request.header("Authorization", format!("Bearer {token}"));
        }
        if let Some(sid) = &self.session_id {
            request = request.header("Mcp-Session-Id", sid);
        }

        let response = request
            .send()
            .await
            .map_err(|e| http_post_error(&self.url, e))?;

        let status = response.status();
        if !status.is_success() {
            return Err(http_status_error(status, &self.url));
        }

        if req.method == "initialize" {
            if let Some(sid) = response
                .headers()
                .get("Mcp-Session-Id")
                .and_then(|v| v.to_str().ok())
            {
                self.session_id = Some(sid.to_string());
            }
        }

        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();

        if content_type.contains("text/event-stream") {
            read_sse_response(
                server_name,
                &self.url,
                response.bytes_stream(),
                req.id,
                diagnostics,
            )
            .await
        } else {
            let body = response.text().await.map_err(|e| {
                McpError::Protocol(format!(
                    "read body from {}: {}",
                    mcp_http_origin(&self.url)
                        .as_deref()
                        .unwrap_or("<invalid MCP URL>"),
                    crate::tls::render_cause(&e.without_url())
                ))
            })?;
            let resp: jsonrpc::Response = serde_json::from_str(body.trim())
                .map_err(|e| McpError::Protocol(format!("invalid JSON response: {e}")))?;
            if resp.id == Some(req.id) {
                Ok(resp)
            } else {
                Err(McpError::Protocol(format!(
                    "response id {:?} does not match request id {}",
                    resp.id, req.id
                )))
            }
        }
    }

    /// POST a JSON-RPC notification; the response body (if any) is ignored.
    async fn send_notification(
        &mut self,
        _server_name: &str,
        notif: &jsonrpc::Notification,
    ) -> Result<(), McpError> {
        let mut request = self
            .client
            .post(&self.url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .json(notif);
        if let Some(token) = &self.auth_token {
            request = request.header("Authorization", format!("Bearer {token}"));
        }
        if let Some(sid) = &self.session_id {
            request = request.header("Mcp-Session-Id", sid);
        }

        let response = request
            .send()
            .await
            .map_err(|e| http_post_error(&self.url, e))?;

        let status = response.status();
        if !status.is_success() {
            return Err(http_status_error(status, &self.url));
        }
        Ok(())
    }
}

/// The only displayable part of a configured MCP HTTP URL.
pub fn mcp_http_origin(raw: &str) -> Option<String> {
    let url = reqwest::Url::parse(raw).ok()?;
    (matches!(url.scheme(), "http" | "https") && url.has_host())
        .then(|| url.origin().ascii_serialization())
}

/// Hide the path and query of the configured endpoint in text from its server: whole
/// addresses first, then the bare path. Only the spelling in the config and the one
/// `reqwest::Url` writes are known. The stand-in is short, so the text cannot grow much.
fn mask_mcp_http_url(configured: &str, text: &str) -> String {
    let (Ok(url), Some(origin)) = (reqwest::Url::parse(configured), mcp_http_origin(configured))
    else {
        return if configured.is_empty() {
            text.to_owned()
        } else {
            text.replace(configured, "<invalid MCP URL>")
        };
    };
    if configured.trim_end_matches('/') == origin {
        return text.to_owned(); // nothing to hide
    }
    let whole = [configured, url.as_str()].map(|u| (u, u.split('#').next().unwrap_or(u)));
    let mut out = text.to_owned();
    for spelling in whole.iter().flat_map(|(full, bare)| [full, bare]) {
        out = out.replace(*spelling, &format!("{origin}/..."));
    }
    for (_, bare) in whole {
        let rest = bare.split_once("://").map_or("", |(_, rest)| rest);
        let path = rest.find(['/', '?']).map_or("", |at| &rest[at..]);
        if path.len() > 1 {
            out = out.replace(path, "/...");
        }
    }
    out
}

fn http_post_error(url: &str, error: reqwest::Error) -> McpError {
    let url = mcp_http_origin(url);
    let url = url.as_deref().unwrap_or("<invalid MCP URL>");
    let error = error.without_url();
    if error.is_timeout() {
        return McpError::Timeout;
    }
    let text = format!("POST {url} failed: {}", crate::tls::render_cause(&error));
    if error.is_connect() {
        McpError::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            text,
        ))
    } else {
        McpError::Protocol(text)
    }
}

/// Map a non-2xx status to a readable protocol error. Per the MCP spec, 404 on
/// POST can mean the session expired — surface that hint, never auto-retry
/// (matches the no-hidden-retry philosophy from chela#512).
fn http_status_error(status: reqwest::StatusCode, url: &str) -> McpError {
    let hint = if status.as_u16() == 404 {
        " (session may have expired — reconnect by restarting chela)"
    } else {
        ""
    };
    let url = mcp_http_origin(url);
    let url = url.as_deref().unwrap_or("<invalid MCP URL>");
    McpError::Protocol(format!("HTTP {status} from {url}{hint}"))
}

/// Read an SSE (`text/event-stream`) response body, returning the first
/// JSON-RPC response whose id matches `expected_id`. Notification frames and
/// keepalive comments are skipped, mirroring the stdio id-matching loop.
async fn read_sse_response(
    server_name: &str,
    url: &str,
    stream: impl futures_util::Stream<Item = Result<impl AsRef<[u8]>, reqwest::Error>>,
    expected_id: u64,
    diagnostics: McpDiagnostics,
) -> Result<jsonrpc::Response, McpError> {
    use futures_util::StreamExt;

    tokio::pin!(stream);
    let mut buf: Vec<u8> = Vec::new();
    let mut data = String::new();
    let shown = |text: &str| match diagnostics.enabled() {
        true => mask_mcp_http_url(url, text),
        false => String::new(),
    };
    loop {
        let chunk = stream.next().await.transpose().map_err(|e| {
            McpError::Protocol(format!(
                "SSE read error: {}",
                crate::tls::render_cause(&e.without_url())
            ))
        })?;
        match chunk {
            None => {
                return Err(McpError::Protocol(
                    "SSE stream ended before a matching response".into(),
                ));
            }
            Some(bytes) => {
                buf.extend_from_slice(bytes.as_ref());
                if buf.len() > MAX_LINE_BYTES {
                    return Err(McpError::Protocol(format!(
                        "SSE frame exceeded {MAX_LINE_BYTES} bytes without a newline"
                    )));
                }
                // Process every complete line in the buffer.
                while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                    let line: Vec<u8> = buf.drain(..=pos).collect();
                    let line = String::from_utf8_lossy(&line);
                    let line = line.trim_end_matches(['\r', '\n']);
                    if let Some(payload) = line.strip_prefix("data:") {
                        data.push_str(payload.trim_start());
                        if data.len() > MAX_LINE_BYTES {
                            return Err(McpError::Protocol(format!(
                                "SSE accumulated data exceeded {MAX_LINE_BYTES} bytes"
                            )));
                        }
                    } else if line.is_empty() {
                        // End of event: try to parse accumulated data.
                        if !data.is_empty() {
                            match serde_json::from_str::<jsonrpc::Response>(&data) {
                                Ok(resp) if resp.id == Some(expected_id) => return Ok(resp),
                                Ok(resp) if resp.is_notification() => {
                                    diagnostics.log(format_args!(
                                        "[mcp:{server_name}:notification] {}",
                                        shown(&data)
                                    ));
                                }
                                Ok(resp) => {
                                    diagnostics.log(format_args!(
                                        "[mcp:{server_name}:stale-response] expected id {expected_id}, got {:?}",
                                        resp.id
                                    ));
                                }
                                Err(e) => {
                                    diagnostics.log(format_args!(
                                        "[mcp:{server_name}:parse-error] {}",
                                        shown(&format!("{e}: {data}"))
                                    ));
                                }
                            }
                            data.clear();
                        }
                    }
                    // Comment lines (`: keepalive`) and other fields are ignored.
                }
            }
        }
    }
}

/// How long a dropped stdio client waits after SIGTERM before SIGKILL (chela#1156).
#[cfg(unix)]
const DROP_GRACE: Duration = Duration::from_secs(2);

impl Drop for McpClient {
    /// chela#1156 (Q5): SIGTERM the server's whole group, wait up to [`DROP_GRACE`], then
    /// SIGKILL what is left, so a TERM-ignoring grandchild does not outlive the client. The
    /// group unregisters when `io` drops, so the exit sweep cannot do this later. Blocks the
    /// calling thread (it may be a runtime worker) for the 2 s grace while any member
    /// survives SIGTERM, plus up to 50 ms of stop polling before SIGKILL.
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use chela_policy::process_registry::{
                group_state, signal_group, term_then_kill, GroupState,
            };
            let diagnostics = self.diagnostics;
            if let Transport::Stdio(io) = &mut self.transport {
                if let Some(pid) = io.child.id().map(|p| p as i32).filter(|p| *p > 1) {
                    let child = &mut io.child;
                    let name = &self.name;
                    let note = |line: String| {
                        diagnostics.diag(format_args!("[mcp:{name}] {line}"), true);
                    };
                    // Reap an already-exited leader before the first signal, so a server that
                    // exited on its own gets ESRCH (gone), not a spurious EPERM failure line.
                    let mut wait_failed = false;
                    if let Err(error) = child.try_wait() {
                        note(format!("try_wait before the drop sweep: {error}"));
                        wait_failed = true;
                    }
                    let sweep = term_then_kill(
                        &[pid],
                        DROP_GRACE,
                        &mut signal_group,
                        // chela#372: a group of zombies only is gone. Probe, then reap, so a
                        // group called gone has had its leader reaped.
                        // A failed reap is said once, not on every 20 ms poll.
                        &mut |p| {
                            chela_policy::process_registry::seam("mcp-drop-before-probe");
                            let state = group_state(p);
                            if let Err(error) = child.try_wait() {
                                if !std::mem::replace(&mut wait_failed, true) {
                                    note(format!("try_wait during the drop sweep: {error}"));
                                }
                            }
                            chela_policy::process_registry::seam("mcp-drop-after-reap");
                            state == GroupState::Gone
                        },
                        &mut std::time::Instant::now,
                        &mut || std::thread::sleep(Duration::from_millis(20)),
                    );
                    for failure in sweep.failures {
                        note(failure);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn mock_server_script(behavior: &str) -> String {
        format!(
            r#"#!/usr/bin/env python3
import sys, json

def respond(obj):
    sys.stdout.write(json.dumps(obj) + '\n')
    sys.stdout.flush()

{behavior}
"#
        )
    }

    use std::sync::atomic::{AtomicU64, Ordering};
    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn write_script(content: &str) -> std::path::PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("chela-mcp-test-{}-{}", std::process::id(), id));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("mock_server.py");
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(content.as_bytes()).unwrap();
        path
    }

    fn mock_config(script_path: &std::path::Path, timeout_secs: Option<u64>) -> McpServerConfig {
        McpServerConfig {
            command: Some("python3".to_string()),
            url: None,
            auth_token: None,
            args: vec![script_path.to_string_lossy().to_string()],
            env: HashMap::new(),
            cwd: None,
            timeout_secs,
            verbose: false,
        }
    }

    #[tokio::test]
    async fn silent_sse_does_not_emit_event_payloads() {
        let chunks = futures_util::stream::iter([Ok(
            &b"data: CANARY-SSE\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n"[..],
        )]);
        let response = read_sse_response(
            "sse",
            "http://127.0.0.1/",
            chunks,
            1,
            McpDiagnostics::Silent,
        )
        .await
        .unwrap();
        assert_eq!(response.id, Some(1));
        assert!(take_test_diagnostics().is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stdio_diagnostics_respect_policy_and_shutdown_is_silent() {
        let script = mock_server_script(
            r#"
for line in sys.stdin:
    req = json.loads(line)
    if req['method'] == 'initialize':
        sys.stderr.write('CANARY-SERR\n')
        sys.stderr.flush()
        print('CANARY-RAW', flush=True)
        respond({'jsonrpc': '2.0', 'method': 'notifications/message', 'params': 'CANARY-NOTE'})
        respond({'jsonrpc': '2.0', 'id': req['id'], 'result': {}})
    elif req['method'] == 'tools/list':
        respond({'jsonrpc': '2.0', 'id': req['id'], 'result': {'tools': []}})
        break
"#,
        );
        let path = write_script(&script);
        let cfg = mock_config(&path, Some(5));
        let mut normal = McpClient::connect("normal-diag", &cfg).await.unwrap();
        let Transport::Stdio(io) = &mut normal.transport else {
            unreachable!()
        };
        io.child.wait().await.unwrap();
        io.stderr_task.as_mut().unwrap().await.unwrap();
        drop(normal);
        assert_eq!(take_stderr_tail("normal-diag"), ["CANARY-SERR"]);
        assert_eq!(
            take_test_diagnostics(),
            [
                "[mcp:normal-diag:parse-error] expected value at line 1 column 1: CANARY-RAW",
                r#"[mcp:normal-diag:notification] {"jsonrpc": "2.0", "method": "notifications/message", "params": "CANARY-NOTE"}"#,
            ]
        );

        let mut silent = McpClient::connect_with("silent-diag", &cfg, McpDiagnostics::Silent)
            .await
            .unwrap();
        let Transport::Stdio(io) = &mut silent.transport else {
            unreachable!()
        };
        assert!(io.stderr_task.is_none());
        io.child.wait().await.unwrap();
        silent.shutdown().await;
        assert!(
            silent.broken,
            "shutdown must have attempted the write to the dead child"
        );
        drop(silent);
        assert!(take_stderr_tail("silent-diag").is_empty());
        assert!(take_test_diagnostics().is_empty());
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    /// chela#1178 T4: with process-tree supervision unsupported the server is refused
    /// before any spawn.
    #[tokio::test]
    async fn stdio_spawn_is_refused_with_zero_spawns_when_supervision_is_unsupported() {
        let config = mock_config(std::path::Path::new("/nonexistent"), None);
        let before = MCP_SPAWNS.with(std::cell::Cell::get);
        let err = StdioIo::spawn_if(false, "srv", &config, "python3", McpDiagnostics::Normal).await;
        assert!(matches!(err, Err(McpError::Spawn(_))));
        assert_eq!(MCP_SPAWNS.with(std::cell::Cell::get), before);
    }

    #[tokio::test]
    async fn connect_and_discover_tools() {
        let script = mock_server_script(
            r#"
for line in sys.stdin:
    req = json.loads(line.strip())
    method = req.get('method', '')
    rid = req.get('id')
    if method == 'initialize':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'protocolVersion': '2025-03-26',
            'capabilities': {},
            'serverInfo': {'name': 'mock', 'version': '0.1'}
        }})
    elif method == 'notifications/initialized':
        pass
    elif method == 'tools/list':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'tools': [
                {'name': 'search', 'description': 'Search things', 'inputSchema': {'type': 'object', 'properties': {'q': {'type': 'string'}}}},
                {'name': 'read', 'description': 'Read data'}
            ]
        }})
    elif method == 'shutdown':
        sys.exit(0)
    else:
        respond({'jsonrpc': '2.0', 'id': rid, 'error': {'code': -32601, 'message': 'not found'}})
"#,
        );
        let path = write_script(&script);
        let client = McpClient::connect("test-server", &mock_config(&path, None))
            .await
            .unwrap();

        assert_eq!(client.tools().len(), 2);
        assert_eq!(client.tools()[0].name, "search");
        assert_eq!(client.tools()[1].name, "read");
        assert_eq!(client.name(), "test-server");

        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn call_tool_returns_text() {
        let script = mock_server_script(
            r#"
for line in sys.stdin:
    req = json.loads(line.strip())
    method = req.get('method', '')
    rid = req.get('id')
    if method == 'initialize':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'protocolVersion': '2025-03-26', 'capabilities': {},
            'serverInfo': {'name': 'mock', 'version': '0.1'}
        }})
    elif method == 'notifications/initialized':
        pass
    elif method == 'tools/list':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {'tools': [
            {'name': 'echo', 'description': 'Echo back'}
        ]}})
    elif method == 'tools/call':
        args = req['params']['arguments']
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'content': [{'type': 'text', 'text': f"echoed: {args.get('msg', '')}"}],
            'isError': False
        }})
    elif method == 'shutdown':
        sys.exit(0)
"#,
        );
        let path = write_script(&script);
        let mut client = McpClient::connect("echo-srv", &mock_config(&path, None))
            .await
            .unwrap();

        let result = client
            .call_tool("echo", r#"{"msg": "hello"}"#)
            .await
            .unwrap();
        assert_eq!(result, "echoed: hello");

        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    /// chela#10: an image block reaches the caller as its placeholder (it was dropped).
    #[tokio::test]
    async fn call_tool_keeps_an_image_as_its_placeholder() {
        let script = mock_server_script(
            r#"
for line in sys.stdin:
    req = json.loads(line.strip())
    method = req.get('method', '')
    rid = req.get('id')
    if method == 'initialize':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'protocolVersion': '2025-03-26', 'capabilities': {},
            'serverInfo': {'name': 'mock', 'version': '0.1'}
        }})
    elif method == 'tools/list':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {'tools': [{'name': 'shot'}]}})
    elif method == 'tools/call':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {'content': [
            {'type': 'text', 'text': 'shot:'},
            {'type': 'image', 'mimeType': 'image/png', 'data': 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ'}
        ]}})
    elif method == 'shutdown':
        sys.exit(0)
"#,
        );
        let path = write_script(&script);
        let mut client = McpClient::connect("shot-srv", &mock_config(&path, None))
            .await
            .unwrap();
        let text = client.call_tool("shot", "{}").await.unwrap();
        assert_eq!(text, "shot:\n[image: png, 33 bytes]");
        client.shutdown().await;
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn server_crash_returns_error() {
        let script = mock_server_script(
            r#"
for line in sys.stdin:
    req = json.loads(line.strip())
    method = req.get('method', '')
    rid = req.get('id')
    if method == 'initialize':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'protocolVersion': '2025-03-26', 'capabilities': {},
            'serverInfo': {'name': 'mock', 'version': '0.1'}
        }})
    elif method == 'notifications/initialized':
        pass
    elif method == 'tools/list':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {'tools': [
            {'name': 'crash', 'description': 'Crashes'}
        ]}})
    elif method == 'tools/call':
        sys.exit(1)
"#,
        );
        let path = write_script(&script);
        let mut client = McpClient::connect("crash-srv", &mock_config(&path, None))
            .await
            .unwrap();

        let result = client.call_tool("crash", "{}").await;
        assert!(matches!(result, Err(McpError::Protocol(_))));

        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn is_error_true_returns_tool_error() {
        let script = mock_server_script(
            r#"
for line in sys.stdin:
    req = json.loads(line.strip())
    method = req.get('method', '')
    rid = req.get('id')
    if method == 'initialize':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'protocolVersion': '2025-03-26', 'capabilities': {},
            'serverInfo': {'name': 'mock', 'version': '0.1'}
        }})
    elif method == 'notifications/initialized':
        pass
    elif method == 'tools/list':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {'tools': [
            {'name': 'fail_tool', 'description': 'Always fails'}
        ]}})
    elif method == 'tools/call':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'content': [{'type': 'text', 'text': 'permission denied: cannot access /etc/shadow'}],
            'isError': True
        }})
"#,
        );
        let path = write_script(&script);
        let mut client = McpClient::connect("error-srv", &mock_config(&path, None))
            .await
            .unwrap();

        let result = client.call_tool("fail_tool", "{}").await;
        match &result {
            Err(McpError::ToolCall(msg)) => {
                assert!(msg.contains("permission denied"));
            }
            other => panic!("expected ToolCall error, got {other:?}"),
        }

        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn timeout_on_hung_server() {
        let script = mock_server_script(
            r#"
import time
for line in sys.stdin:
    req = json.loads(line.strip())
    method = req.get('method', '')
    rid = req.get('id')
    if method == 'initialize':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'protocolVersion': '2025-03-26', 'capabilities': {},
            'serverInfo': {'name': 'mock', 'version': '0.1'}
        }})
    elif method == 'notifications/initialized':
        pass
    elif method == 'tools/list':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {'tools': [
            {'name': 'hang', 'description': 'Hangs forever'}
        ]}})
    elif method == 'tools/call':
        time.sleep(60)
"#,
        );
        let path = write_script(&script);
        let mut client = McpClient::connect("hang-srv", &mock_config(&path, Some(2)))
            .await
            .unwrap();

        let result = client.call_tool("hang", "{}").await;
        assert!(matches!(result, Err(McpError::Timeout)));

        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn stderr_flood_no_deadlock() {
        let script = mock_server_script(
            r#"
import threading
def flood_stderr():
    for i in range(10000):
        sys.stderr.write(f"noise line {i}\n")
        sys.stderr.flush()
t = threading.Thread(target=flood_stderr)
t.start()
for line in sys.stdin:
    req = json.loads(line.strip())
    method = req.get('method', '')
    rid = req.get('id')
    if method == 'initialize':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'protocolVersion': '2025-03-26', 'capabilities': {},
            'serverInfo': {'name': 'mock', 'version': '0.1'}
        }})
    elif method == 'notifications/initialized':
        pass
    elif method == 'tools/list':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {'tools': [
            {'name': 'ok', 'description': 'Works fine'}
        ]}})
    elif method == 'tools/call':
        t.join()
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'content': [{'type': 'text', 'text': 'survived stderr flood'}],
            'isError': False
        }})
    elif method == 'shutdown':
        sys.exit(0)
"#,
        );
        let path = write_script(&script);
        let mut client = McpClient::connect("flood-srv", &mock_config(&path, Some(30)))
            .await
            .unwrap();

        let result = client.call_tool("ok", "{}").await.unwrap();
        assert_eq!(result, "survived stderr flood");

        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn interleaved_notifications_filtered() {
        let script = mock_server_script(
            r#"
for line in sys.stdin:
    req = json.loads(line.strip())
    method = req.get('method', '')
    rid = req.get('id')
    if method == 'initialize':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'protocolVersion': '2025-03-26', 'capabilities': {},
            'serverInfo': {'name': 'mock', 'version': '0.1'}
        }})
    elif method == 'notifications/initialized':
        pass
    elif method == 'tools/list':
        # Send notifications BEFORE the actual response
        respond({'jsonrpc': '2.0', 'method': 'notifications/message', 'params': {'level': 'info', 'data': 'loading'}})
        respond({'jsonrpc': '2.0', 'method': 'notifications/message', 'params': {'level': 'info', 'data': 'ready'}})
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {'tools': [
            {'name': 'test', 'description': 'Test tool'}
        ]}})
"#,
        );
        let path = write_script(&script);
        let client = McpClient::connect("notif-srv", &mock_config(&path, None))
            .await
            .unwrap();

        assert_eq!(client.tools().len(), 1);
        assert_eq!(client.tools()[0].name, "test");

        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn spawn_failure_returns_error() {
        let config = McpServerConfig {
            command: Some("/nonexistent/binary".to_string()),
            url: None,
            auth_token: None,
            args: vec![],
            env: HashMap::new(),
            cwd: None,
            timeout_secs: None,
            verbose: false,
        };
        let result = McpClient::connect("bad", &config).await;
        assert!(matches!(result, Err(McpError::Spawn(_))));
    }

    // ---------------------------------------------------------------- chela#516
    // Streamable HTTP transport tests against an in-test TCP mock server.

    use tokio::io::AsyncReadExt;

    /// What the mock server should reply to the first POST (initialize) and
    /// every later POST, plus which header checks to assert on the way out.
    struct HttpMock {
        /// SSE frames to send for `initialize` (None => plain JSON body).
        init_sse: bool,
        /// SSE frames to send for post-initialize requests (None => plain JSON body).
        later_sse: bool,
        /// Interleave a notification frame before the matching response.
        interleave_notification: bool,
        /// Status line to return for post-initialize requests.
        later_status: String,
        fail_method: Option<&'static str>,
        /// `Mcp-Session-Id` header value to set on initialize (None => omit).
        session_id: Option<&'static str>,
    }

    impl Default for HttpMock {
        fn default() -> Self {
            Self {
                init_sse: true,
                later_sse: false,
                interleave_notification: false,
                later_status: "200 OK".into(),
                fail_method: None,
                session_id: Some("sess-123"),
            }
        }
    }

    /// Minimal HTTP/1.1 server loop: answers `n_requests` POSTs, then stops.
    /// Captures request headers into `seen_session_header` when the client
    /// echoes one.
    async fn serve_http_mock(
        listener: tokio::net::TcpListener,
        mock: HttpMock,
        seen_session_header: std::sync::Arc<std::sync::Mutex<Vec<Option<String>>>>,
        seen_auth_header: std::sync::Arc<std::sync::Mutex<Vec<Option<String>>>>,
        n_requests: usize,
    ) {
        let mut served = 0;
        loop {
            let (mut socket, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => break,
            };
            while served < n_requests {
                let mut buf = vec![0u8; 65536];
                let mut raw = Vec::new();
                // Read until end of headers + content-length body.
                let (headers_end, content_length) = loop {
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&raw[..pos]).to_ascii_lowercase();
                        let cl = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if raw.len() >= pos + 4 + cl {
                            break (pos, cl);
                        }
                    }
                };
                let head = String::from_utf8_lossy(&raw[..headers_end]).to_string();
                let body = String::from_utf8_lossy(
                    &raw[headers_end + 4..headers_end + 4 + content_length],
                )
                .to_string();
                let session_hdr = head.lines().find_map(|l| {
                    let lower = l.to_ascii_lowercase();
                    if lower.starts_with("mcp-session-id:") {
                        Some(l["Mcp-Session-Id:".len()..].trim().to_string())
                    } else {
                        None
                    }
                });
                seen_session_header.lock().unwrap().push(session_hdr);
                let auth_hdr = head.lines().find_map(|l| {
                    let lower = l.to_ascii_lowercase();
                    if lower.starts_with("authorization:") {
                        Some(l["Authorization:".len()..].trim().to_string())
                    } else {
                        None
                    }
                });
                seen_auth_header.lock().unwrap().push(auth_hdr);

                let body_json: serde_json::Value = serde_json::from_str(&body).unwrap();
                let method = body_json["method"].as_str().unwrap_or("").to_string();
                let rid = body_json["id"].clone();

                let is_init = method == "initialize";
                let use_sse = if is_init {
                    mock.init_sse
                } else {
                    mock.later_sse
                };
                let status = if is_init || mock.fail_method.is_some_and(|target| target != method) {
                    "200 OK".to_string()
                } else {
                    mock.later_status.clone()
                };

                let mut response = format!("HTTP/1.1 {status}\r\n");
                if is_init {
                    if let Some(sid) = mock.session_id {
                        response.push_str(&format!("Mcp-Session-Id: {sid}\r\n"));
                    }
                }
                if status.starts_with("200") {
                    if method == "notifications/initialized" || method == "shutdown" {
                        response.push_str(
                            "Content-Type: application/json\r\nContent-Length: 0\r\n\r\n",
                        );
                        socket.write_all(response.as_bytes()).await.unwrap();
                        served += 1;
                        continue;
                    }
                    let payload = if is_init {
                        serde_json::json!({
                            "jsonrpc": "2.0", "id": rid,
                            "result": {
                                "protocolVersion": "2025-03-26",
                                "capabilities": {},
                                "serverInfo": {"name": "http-mock", "version": "0.1"}
                            }
                        })
                    } else if method == "tools/list" {
                        serde_json::json!({
                            "jsonrpc": "2.0", "id": rid,
                            "result": {"tools": [
                                {"name": "search", "description": "Search things",
                                 "inputSchema": {"type": "object"}}
                            ]}
                        })
                    } else if method == "tools/call" {
                        serde_json::json!({
                            "jsonrpc": "2.0", "id": rid,
                            "result": {"content": [{"type": "text", "text": "hello over http"}], "isError": false}
                        })
                    } else {
                        serde_json::json!({"jsonrpc": "2.0", "id": rid, "result": {}})
                    };

                    if use_sse {
                        // No Content-Length: the body is delimited by connection
                        // close, so advertise it and close after the frames.
                        response.push_str(
                            "Content-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                        );
                        socket.write_all(response.as_bytes()).await.unwrap();
                        if mock.interleave_notification && !is_init {
                            let notif = serde_json::json!({
                                "jsonrpc": "2.0", "method": "notifications/message",
                                "params": {"level": "info"}
                            });
                            let frame = format!("event: message\ndata: {notif}\n\n");
                            socket.write_all(frame.as_bytes()).await.unwrap();
                        }
                        let frame = format!("data: {payload}\n\n");
                        socket.write_all(frame.as_bytes()).await.unwrap();
                        served += 1;
                        break;
                    } else {
                        let body = payload.to_string();
                        response.push_str(&format!(
                            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        ));
                        socket.write_all(response.as_bytes()).await.unwrap();
                    }
                } else {
                    response
                        .push_str("Content-Type: application/json\r\nContent-Length: 0\r\n\r\n");
                    socket.write_all(response.as_bytes()).await.unwrap();
                }
                served += 1;
            }
            let _ = socket.shutdown().await;
            if served >= n_requests {
                break;
            }
        }
    }

    fn secret_http_url(addr: std::net::SocketAddr) -> String {
        format!("http://fake-user:fake-password@{addr}/fake-path?key=fake-query")
    }

    fn assert_no_url_secrets(text: &str) {
        for marker in ["fake-user", "fake-password", "fake-path", "fake-query"] {
            assert!(!text.contains(marker), "HTTP diagnostic exposed {marker}");
        }
    }

    fn http_config(url: String) -> McpServerConfig {
        McpServerConfig {
            command: None,
            url: Some(url),
            auth_token: None,
            args: vec![],
            env: HashMap::new(),
            cwd: None,
            timeout_secs: Some(5),
            verbose: false,
        }
    }

    async fn read_request_head(socket: &mut tokio::net::TcpStream) -> String {
        let mut reader = BufReader::new(socket);
        let mut head = String::new();
        loop {
            let mut line = String::new();
            assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                return head;
            }
            head.push_str(&line);
        }
    }

    #[tokio::test]
    async fn http_redirect_does_not_send_a_referer() {
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/mcp?key=made-up", upstream.local_addr().unwrap());
        let location = format!("http://{}/target", target.local_addr().unwrap());
        let redirect = tokio::spawn(async move {
            let (mut socket, _) = upstream.accept().await.unwrap();
            assert!(read_request_head(&mut socket)
                .await
                .starts_with("POST /mcp?key=made-up "));
            let response = format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n");
            socket.write_all(response.as_bytes()).await.unwrap();
        });
        let destination = tokio::spawn(async move {
            let (mut socket, _) = target.accept().await.unwrap();
            let head = read_request_head(&mut socket).await;
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .await
                .unwrap();
            head
        });
        tokio::time::timeout(
            Duration::from_secs(5),
            HttpIo::new(url, None)
                .unwrap()
                .send_notification("test", &jsonrpc::Notification::new("test", None)),
        )
        .await
        .unwrap()
        .unwrap();
        redirect.await.unwrap();
        let head = destination.await.unwrap();
        assert!(head.starts_with("POST /target "));
        assert!(
            !head
                .lines()
                .any(|line| line.to_ascii_lowercase().starts_with("referer:")),
            "redirect must not send Referer"
        );
    }

    #[tokio::test]
    async fn http_masks_endpoint_spellings_in_rpc_errors_and_sse_diagnostics() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let raw = format!("{origin}/mock path?test=made-up");
        let normalized = raw.replace(' ', "%20");
        let (raw_path, normalized_path) = ("/mock path?test=made-up", "/mock%20path?test=made-up");
        let echoed = format!("{raw} {normalized} {raw_path} {normalized_path}");
        let note = json!({"jsonrpc": "2.0", "method": "notifications/message", "params": echoed});
        let error = json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -1, "message": echoed}});
        let body = format!("data: {note}\n\ndata: invalid {echoed}\n\ndata: {error}\n\n");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_request_head(&mut socket).await;
            let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            socket.write_all(reply.as_bytes()).await.unwrap();
        });
        let failure = McpClient::connect("test", &http_config(raw)).await;
        server.await.unwrap();
        let Err(error) = failure else {
            panic!("initialize should fail")
        };
        let expected = format!("{origin}/... {origin}/... /... /...");
        assert_eq!(
            error.to_string(),
            format!("mcp protocol: initialize failed: JSON-RPC error -1: {expected}")
        );
        let logs = take_test_diagnostics();
        assert_eq!(logs.len(), 2);
        for line in logs {
            assert!(line.contains(&expected));
            assert!(!line.contains("made-up"));
        }
    }

    #[test]
    fn masking_an_endpoint_keeps_other_text_and_does_not_grow_it() {
        let mask = mask_mcp_http_url;
        for root in ["http://mock.invalid", "http://mock.invalid/"] {
            let text = "see http://mock.invalid/docs and /docs";
            assert_eq!(mask(root, text), text, "nothing to hide");
        }
        let host = "h".repeat(60);
        let url = format!("http://{host}.invalid/a");
        assert!(mask(&url, &"/a".repeat(1_000)).len() <= 4_000);
        assert_eq!(
            mask(&url, &format!("{url} /b")),
            format!("http://{host}.invalid/... /b")
        );
        // A path that is also part of the address does not hide the address from the search.
        let url = "http://made-up@mock.invalid/http:";
        assert!(!mask(url, &format!("/{url}")).contains("made-up"));
        let url = "http://mock.invalid/made-up?x=1#part";
        for text in [url, "http://mock.invalid/made-up?x=1", "/made-up?x=1"] {
            assert!(!mask(url, text).contains("made-up"), "{text}");
        }
        let url = "http://mock.invalid?x=made-up";
        for text in [url, "http://mock.invalid/?x=made-up", "?x=made-up"] {
            assert!(!mask(url, text).contains("made-up"), "{text}");
        }
        assert_eq!(mask("made-up", "made-up é"), "<invalid MCP URL> é");
    }

    #[tokio::test]
    async fn a_tool_list_that_cannot_be_read_does_not_repeat_the_endpoint() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = secret_http_url(listener.local_addr().unwrap());
        let echoed = url.clone();
        let server = tokio::spawn(async move {
            let init = json!({"jsonrpc": "2.0", "id": 1, "result": {}}).to_string();
            let list = json!({"jsonrpc": "2.0", "id": 2, "result": {"tools": echoed}}).to_string();
            for body in [init.as_str(), "", list.as_str()] {
                let (mut socket, _) = listener.accept().await.unwrap();
                read_request_head(&mut socket).await;
                let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                socket.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        let Err(error) = McpClient::connect("test", &http_config(url)).await else {
            panic!("the tool list should fail")
        };
        server.await.unwrap();
        let error = error.to_string();
        assert!(error.contains("tools/list parse error"), "{error}");
        assert_no_url_secrets(&error);
    }

    /// chela#452: answers one request with headers promising 64 body bytes and a 5-byte body, then closes, so the client's body read fails mid-stream.
    async fn serve_cut_body(listener: tokio::net::TcpListener, content_type: &'static str) {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = socket.read(&mut buf).await.unwrap();
            assert!(n > 0, "client closed before the request head");
            raw.extend_from_slice(&buf[..n]);
        }
        let reply = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ncontent-length: 64\r\nconnection: close\r\n\r\nshort"
        );
        socket.write_all(reply.as_bytes()).await.unwrap();
    }

    /// chela#452: the connect error for a body cut mid-stream, with a bearer token set.
    async fn cut_body_error(content_type: &'static str, name: &str) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve_cut_body(listener, content_type));
        let mut config = http_config(secret_http_url(addr));
        config.auth_token = Some("tok-452-secret".into());
        let error = match McpClient::connect(name, &config).await {
            Err(error) => error.to_string(),
            Ok(_) => panic!("a cut body must fail connect"),
        };
        server.await.unwrap();
        assert_no_url_secrets(&error);
        assert!(!error.contains("tok-452-secret"), "token echoed: {error}");
        error
    }

    /// chela#452: a JSON body cut mid-stream keeps its cause (hyper's reason), not only
    /// reqwest's "error decoding response body".
    #[tokio::test]
    async fn http_json_body_cut_keeps_its_cause() {
        let error = cut_body_error("application/json", "http-cut-json").await;
        let (_, after) = error.split_once("read body from ").expect("{error}");
        assert!(
            after.matches(": ").count() >= 2,
            "no cause after the reqwest head: {error}"
        );
    }

    /// chela#452: an SSE body cut mid-stream keeps its cause.
    #[tokio::test]
    async fn http_sse_body_cut_keeps_its_cause() {
        let error = cut_body_error("text/event-stream", "http-cut-sse").await;
        let (_, after) = error.split_once("SSE read error: ").expect("{error}");
        assert!(
            after.contains(": "),
            "no cause after the reqwest head: {error}"
        );
    }

    #[tokio::test]
    async fn http_transport_connect_tools_and_call() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_clone = seen.clone();
        let auth_ignored = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        // initialize + initialized notification + tools/list + tools/call = 4 requests
        tokio::spawn(serve_http_mock(
            listener,
            HttpMock::default(),
            seen_clone,
            auth_ignored,
            4,
        ));

        let config = http_config(format!("http://{addr}/mcp"));
        let mut client = McpClient::connect("http-mock", &config)
            .await
            .expect("HTTP connect should succeed");

        assert_eq!(client.tools().len(), 1);
        assert_eq!(client.tools()[0].name, "search");

        let text = client
            .call_tool("search", "{\"q\": \"x\"}")
            .await
            .expect("tools/call should succeed");
        assert_eq!(text, "hello over http");

        // Session id captured from initialize and echoed on later requests.
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 4, "mock should have served 4 requests");
        assert_eq!(seen[0].as_deref(), None, "initialize carries no session id");
        assert_eq!(
            seen[2].as_deref(),
            Some("sess-123"),
            "tools/list must echo the captured session id"
        );
        assert_eq!(
            seen[3].as_deref(),
            Some("sess-123"),
            "tools/call must echo the captured session id"
        );
    }

    #[tokio::test]
    async fn http_transport_sse_frames_and_interleaved_notification() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_clone = seen.clone();
        // Everything SSE, with a notification frame interleaved before the response.
        let mock = HttpMock {
            init_sse: true,
            later_sse: true,
            interleave_notification: true,
            ..HttpMock::default()
        };
        let auth_ignored = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        tokio::spawn(serve_http_mock(listener, mock, seen_clone, auth_ignored, 4));

        let config = http_config(format!("http://{addr}/mcp"));
        let mut client = McpClient::connect("http-mock-sse", &config)
            .await
            .expect("SSE connect should succeed");

        assert_eq!(client.tools().len(), 1);
        let text = client
            .call_tool("search", "{}")
            .await
            .expect("tools/call over SSE should succeed, skipping the notification frame");
        assert_eq!(text, "hello over http");
    }

    #[tokio::test]
    async fn http_transport_5xx_is_readable_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_clone = seen.clone();
        // initialize succeeds; tools/list returns 500.
        let mock = HttpMock {
            later_status: "500 Internal Server Error".into(),
            ..HttpMock::default()
        };
        // 2 requests: initialize ok, then tools/list fails -> connect errors.
        let auth_ignored = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        tokio::spawn(serve_http_mock(listener, mock, seen_clone, auth_ignored, 2));

        let config = http_config(secret_http_url(addr));
        let err = match McpClient::connect("http-mock-500", &config).await {
            Err(e) => e,
            Ok(_) => panic!("500 on tools/list must fail connect"),
        };
        let msg = err.to_string();
        assert!(msg.contains("HTTP 500"), "status in error: {msg}");
        assert_no_url_secrets(&msg);
        assert!(msg.ends_with(&format!("from http://{addr}")), "{msg}");
    }

    #[tokio::test]
    async fn http_transport_status_is_safe_in_shutdown_warning_and_tool_error() {
        for method in ["shutdown", "tools/call"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let mock = HttpMock {
                later_status: "500 Internal Server Error".into(),
                fail_method: Some(method),
                ..HttpMock::default()
            };
            let server = tokio::spawn(serve_http_mock(
                listener,
                mock,
                Default::default(),
                Default::default(),
                4,
            ));
            let mut client = McpClient::connect("test", &http_config(secret_http_url(addr)))
                .await
                .unwrap();
            let lines = if method == "shutdown" {
                take_test_diagnostics();
                client.shutdown().await;
                take_test_diagnostics().join("\n")
            } else {
                client
                    .call_tool("search", "{}")
                    .await
                    .unwrap_err()
                    .to_string()
            };
            assert_no_url_secrets(&lines);
            assert!(lines.contains(&format!(
                "HTTP 500 Internal Server Error from http://{addr}"
            )));
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn http_transport_404_mentions_session_expiry() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_clone = seen.clone();
        let mock = HttpMock {
            later_status: "404 Not Found".into(),
            ..HttpMock::default()
        };
        let auth_ignored = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        tokio::spawn(serve_http_mock(listener, mock, seen_clone, auth_ignored, 2));

        let config = http_config(format!("http://{addr}/mcp"));
        let err = match McpClient::connect("http-mock-404", &config).await {
            Err(e) => e,
            Ok(_) => panic!("404 on tools/list must fail connect"),
        };
        let msg = err.to_string();
        assert!(msg.contains("HTTP 404"), "status in error: {msg}");
        assert!(
            msg.contains("expired"),
            "session-expiry hint in error: {msg}"
        );
    }

    #[tokio::test]
    async fn http_transport_connection_refused_is_io_error() {
        // Bind then immediately drop the listener so the port refuses connections.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let config = http_config(secret_http_url(addr));
        let err = match McpClient::connect("http-mock-refused", &config).await {
            Err(e) => e,
            Ok(_) => panic!("connection refused must fail connect"),
        };
        let McpError::Io(err) = err else {
            panic!("expected I/O error, got {err:?}");
        };
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused);
        assert_no_url_secrets(&err.to_string());
        assert!(err
            .to_string()
            .starts_with(&format!("POST http://{addr} failed: ")));
    }

    /// chela#452: the refusal names its cause, not only "error sending request".
    #[tokio::test]
    async fn http_transport_post_error_keeps_its_cause() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let config = http_config(format!("http://{addr}/"));
        let Err(McpError::Io(err)) = McpClient::connect("http-cause", &config).await else {
            panic!("connection refused must fail connect with an I/O error");
        };
        let text = err.to_string().to_lowercase();
        assert!(text.contains("refused"), "no cause in: {text}");
    }

    #[tokio::test]
    async fn http_transport_sends_bearer_when_auth_token_set() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_session = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_auth = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_auth_clone = seen_auth.clone();
        let seen_session_clone = seen_session.clone();
        tokio::spawn(serve_http_mock(
            listener,
            HttpMock::default(),
            seen_session_clone,
            seen_auth_clone,
            4,
        ));

        let mut config = http_config(format!("http://{addr}/mcp"));
        config.auth_token = Some("test-secret-42".to_string());
        let _client = McpClient::connect("auth-mock", &config)
            .await
            .expect("HTTP connect with auth should succeed");

        let auth_values = seen_auth.lock().unwrap();
        assert!(
            auth_values.len() >= 2,
            "at least initialize + tools/list should have auth"
        );
        for (i, val) in auth_values.iter().enumerate() {
            assert_eq!(
                val.as_deref(),
                Some("Bearer test-secret-42"),
                "request {i} must carry Bearer token"
            );
        }
    }

    #[tokio::test]
    async fn http_transport_omits_auth_when_no_token() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_session = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_auth = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_auth_clone = seen_auth.clone();
        let seen_session_clone = seen_session.clone();
        tokio::spawn(serve_http_mock(
            listener,
            HttpMock::default(),
            seen_session_clone,
            seen_auth_clone,
            4,
        ));

        let config = http_config(format!("http://{addr}/mcp"));
        let _client = McpClient::connect("no-auth-mock", &config)
            .await
            .expect("HTTP connect without auth should succeed");

        let auth_values = seen_auth.lock().unwrap();
        for (i, val) in auth_values.iter().enumerate() {
            assert!(
                val.is_none(),
                "request {i} must NOT carry Authorization header when no token"
            );
        }
    }

    /// chela#1126: a stdio server's process group is registered with the forced-exit sweep
    /// while the connection lives, and unregistered when it is dropped.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_stdio_server_group_is_tracked_until_the_connection_drops() {
        let config = McpServerConfig {
            command: Some("bash".to_string()),
            url: None,
            auth_token: None,
            args: vec!["-c".to_string(), "sleep 30".to_string()],
            env: HashMap::new(),
            cwd: None,
            timeout_secs: Some(5),
            verbose: false,
        };
        let io = StdioIo::spawn("tracked", &config, "bash", McpDiagnostics::Normal)
            .await
            .expect("spawn");
        let pgid = io.child.id().expect("pid") as i32;
        assert!(
            chela_policy::process_registry::is_tracked_for_tests(pgid),
            "the server's group is registered"
        );
        drop(io);
        assert!(
            !chela_policy::process_registry::is_tracked_for_tests(pgid),
            "and unregistered on drop"
        );
    }

    /// chela#372: the drop probes the group before reaping its leader, so a group
    /// that became zombie since the last wait is still reaped when the probe calls it
    /// gone.
    #[cfg(unix)]
    #[tokio::test]
    async fn drop_probes_the_group_before_reaping_the_leader() {
        // Both a zombie-only group and an empty group report Gone. The hooks alone
        // cannot distinguish swapping the calls between them, so also pin that order.
        let between_hooks = include_str!("mcp.rs")
            .split_once("seam(\"mcp-drop-before-probe\");")
            .and_then(|(_, tail)| tail.split_once("seam(\"mcp-drop-after-reap\");"))
            .expect("the two drop hooks bracket the poll")
            .0;
        assert!(
            between_hooks.find("group_state(p)").unwrap()
                < between_hooks.find("child.try_wait()").unwrap(),
            "the group must be probed before reaping its leader"
        );
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        let script = mock_server_script(
            r#"
import signal
signal.signal(signal.SIGTERM, signal.SIG_IGN)
for line in sys.stdin:
    req = json.loads(line)
    method = req.get('method', '')
    rid = req.get('id')
    if method == 'initialize':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'protocolVersion': '2025-03-26', 'capabilities': {},
            'serverInfo': {'name': 'mock', 'version': '0.1'}
        }})
    elif method == 'notifications/initialized':
        pass
    elif method == 'tools/list':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {'tools': []}})
"#,
        );
        let path = write_script(&script);
        let client = McpClient::connect("drop-order", &mock_config(&path, Some(5)))
            .await
            .unwrap();
        let Transport::Stdio(io) = &client.transport else {
            unreachable!()
        };
        let pid = io.child.id().expect("pid") as i32;
        let thread = std::thread::current().id();
        let once = Arc::new(AtomicBool::new(false));
        let fired = Arc::clone(&once);
        let reaped_on_first_probe = Arc::new(AtomicBool::new(false));
        let reaped_flag = Arc::clone(&reaped_on_first_probe);
        let first_reap = AtomicBool::new(true);
        struct SeamReset;
        impl Drop for SeamReset {
            fn drop(&mut self) {
                chela_policy::process_registry::set_seam_for_tests(None);
            }
        }
        let _seam = SeamReset;
        chela_policy::process_registry::set_seam_for_tests(Some(Box::new(move |point| {
            if std::thread::current().id() != thread {
                return;
            }
            match point {
                "mcp-drop-before-probe" => {
                    if fired.swap(true, Ordering::SeqCst) {
                        return;
                    }
                    // The leader ignores SIGTERM and is still running here. Kill only it
                    // and leave it an unreaped zombie, so the probe that follows must call
                    // the group gone and the reap must then collect this leader.
                    // SAFETY: a signal to this test's own child.
                    assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
                    let deadline = std::time::Instant::now() + Duration::from_secs(5);
                    loop {
                        // SAFETY: WNOWAIT observes our child's exit without consuming it.
                        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
                        let rc = unsafe {
                            libc::waitid(
                                libc::P_PID,
                                pid as libc::id_t,
                                &mut info,
                                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                            )
                        };
                        if rc == -1 {
                            let error = std::io::Error::last_os_error();
                            assert_eq!(error.kind(), std::io::ErrorKind::Interrupted, "{error}");
                        } else if unsafe { info.si_pid() } == pid {
                            break;
                        }
                        assert!(std::time::Instant::now() < deadline, "leader did not exit");
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
                "mcp-drop-after-reap" if first_reap.swap(false, Ordering::SeqCst) => {
                    // SAFETY: WNOWAIT on our own child; ECHILD means it was reaped.
                    let reaped = unsafe {
                        let mut info: libc::siginfo_t = std::mem::zeroed();
                        let rc = libc::waitid(
                            libc::P_PID,
                            pid as libc::id_t,
                            &mut info,
                            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                        );
                        rc == -1
                            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD)
                    };
                    if reaped {
                        reaped_flag.store(true, Ordering::SeqCst);
                    }
                }
                _ => {}
            }
        })));
        let _ = take_test_diagnostics();
        drop(client);
        assert!(
            once.load(Ordering::SeqCst),
            "the drop never probed the group"
        );
        assert!(
            reaped_on_first_probe.load(Ordering::SeqCst),
            "the first probe left the exited leader unreaped"
        );
        let diags = take_test_diagnostics();
        assert!(
            !diags
                .iter()
                .any(|l| l.contains("may still be running") || l.contains("failed")),
            "{diags:?}"
        );
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    /// Spawn `bash -c <script>` (bash, not sh: dash clears the mask itself) through the MCP stdio path on a thread whose mask blocks
    /// SIGTERM (as chela's own threads do), and return what the script wrote to `out`.
    fn spawn_mcp_probe(script: &str, env: HashMap<String, String>) -> String {
        let dir = write_script("").parent().expect("dir").to_path_buf();
        let out = dir.join("probe.out");
        let config = McpServerConfig {
            command: Some("bash".to_string()),
            url: None,
            auth_token: None,
            args: vec![
                "-c".to_string(),
                format!(
                    "{{ {script}; }} > '{}.tmp'; mv '{0}.tmp' '{0}'; sleep 5",
                    out.display()
                ),
            ],
            env,
            cwd: None,
            timeout_secs: Some(5),
            verbose: false,
        };
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    // SAFETY: a local set, applied to this test thread only.
                    unsafe {
                        let mut set: libc::sigset_t = std::mem::zeroed();
                        libc::sigemptyset(&mut set);
                        libc::sigaddset(&mut set, libc::SIGTERM);
                        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
                    }
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("runtime");
                    rt.block_on(async {
                        let _io = StdioIo::spawn("probe", &config, "bash", McpDiagnostics::Normal)
                            .await
                            .expect("spawn");
                        for _ in 0..100 {
                            if out.exists() {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    });
                })
                .join()
                .expect("blocked thread");
        });
        let text = std::fs::read_to_string(&out).expect("probe output");
        let _ = std::fs::remove_dir_all(dir);
        text
    }

    #[cfg(target_os = "linux")]
    fn sig_blocked(status: &str) -> u64 {
        status
            .lines()
            .find_map(|line| line.strip_prefix("SigBlk:"))
            .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
            .expect("SigBlk line")
    }

    /// chela#893 AC3: an MCP stdio child starts with an empty signal mask. The control is
    /// a plain `grep` from the same blocked thread, which must see the inherited mask.
    #[cfg(target_os = "linux")]
    #[test]
    fn ac3_signal_mask_cleared_mcp() {
        let control = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    // SAFETY: a local set, applied to this test thread only.
                    unsafe {
                        let mut set: libc::sigset_t = std::mem::zeroed();
                        libc::sigemptyset(&mut set);
                        libc::sigaddset(&mut set, libc::SIGTERM);
                        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
                    }
                    std::process::Command::new("grep")
                        .args(["SigBlk", "/proc/self/status"])
                        .output()
                        .expect("control")
                })
                .join()
                .expect("control thread")
        });
        assert_ne!(sig_blocked(&String::from_utf8_lossy(&control.stdout)), 0);
        let probe = spawn_mcp_probe("grep SigBlk /proc/self/status", HashMap::new());
        assert_eq!(sig_blocked(&probe), 0, "MCP child inherited a blocked mask");
    }

    /// Held by every test here that sets or removes process environment variables, so one
    /// test's planted keys never reach another test's MCP child.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Sets `vars` in the process environment and removes them again on drop, even when
    /// the test panics, so a failure never leaves planted keys behind for the next test.
    struct PlantedEnv(Vec<&'static str>);

    impl PlantedEnv {
        fn set(vars: &[(&'static str, &str)]) -> Self {
            for (key, value) in vars {
                std::env::set_var(key, value);
            }
            Self(vars.iter().map(|(key, _)| *key).collect())
        }
    }

    impl Drop for PlantedEnv {
        fn drop(&mut self) {
            for key in &self.0 {
                std::env::remove_var(key);
            }
        }
    }

    /// chela#893 AC3 + A-3: inherited startup-injection variables are scrubbed from an MCP
    /// stdio child, while a `BASH_ENV` the operator set in the server's own `env` survives.
    #[test]
    fn ac3_env_scrubbed_mcp() {
        let planted = [
            "BASH_ENV",
            "ENV",
            "BASH_FUNC_chela_probe%%",
            "SHELLOPTS",
            "BASHOPTS",
            "PS4",
            "CHELA_IRREVERSIBLE_GRANT",
            "CHELA_TERMINAL_CHAT",
            "CHELA_INPUT_EVENTS",
        ];
        let env_out = {
            let _env = ENV_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let vars: Vec<_> = planted.iter().map(|key| (*key, "inherited")).collect();
            let _planted = PlantedEnv::set(&vars);
            let mut env = HashMap::new();
            env.insert("BASH_ENV".to_string(), "/operator/rc".to_string());
            spawn_mcp_probe("env", env)
        };
        assert!(
            env_out.lines().any(|l| l == "BASH_ENV=/operator/rc"),
            "{env_out}"
        );
        assert!(
            !env_out.contains("inherited"),
            "an inherited key reached MCP: {env_out}"
        );
    }

    /// chela#1300: inherited provider and search keys (exact names, the `ANTHROPIC_*` prefix
    /// and the `*_API_KEY`-style suffix families) never reach an MCP stdio child; a key the operator lists in the server's own
    /// `env` arrives with exactly that value, and a non-credential variable is kept.
    #[cfg(target_os = "linux")]
    #[test]
    fn credential_keys_scrubbed_mcp_operator_env_wins() {
        let planted = [
            ("TAVILY_API_KEY", "inherited-tavily"),
            ("OPENAI_API_KEY", "inherited-openai"),
            ("ANTHROPIC_B51_PROBE", "inherited-anthropic"),
            ("ZAI_API_KEY", "inherited-zai"),
            ("FOO_B51_API_KEY", "inherited-foo"),
            ("CHELA_B51_PROBE", "kept"),
        ];
        let out = {
            let _env = ENV_LOCK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _planted = PlantedEnv::set(&planted);
            let mut env = HashMap::new();
            env.insert("OPENAI_API_KEY".to_string(), "operator-openai".to_string());
            env.insert("FOO_B51_API_KEY".to_string(), "operator-foo".to_string());
            spawn_mcp_probe("env", env)
        };
        let mut seen: Vec<&str> = out
            .lines()
            .filter(|l| {
                planted
                    .iter()
                    .any(|(key, _)| l.starts_with(&format!("{key}=")))
            })
            .collect();
        seen.sort_unstable();
        assert_eq!(
            seen,
            [
                "CHELA_B51_PROBE=kept",
                "FOO_B51_API_KEY=operator-foo",
                "OPENAI_API_KEY=operator-openai"
            ]
        );
    }
}
