//! Framed input (`--input-format stream-json`): parse, authenticate (HMAC over
//! `sha2`), epoch-fence, and bound ingress.
//!
//! The frame types are the full P1a–P1d surface so later sub-PRs do not touch
//! the wire. P1a routes `prompt`, `interrupt`, `end` and `attach_hello`; the
//! reader acks every other authenticated type as rejected with
//! `unsupported_in_this_phase`.
//!
//! # Authentication model (plan N3/P1b 5b)
//!
//! `mac = HMAC-SHA256(K, canonical_json(frame without mac))`. HMAC is
//! implemented directly over the workspace `sha2` crate (RFC 2104) — no new
//! dependency. A line with a VALID MAC that fails the epoch/`n`/`id` checks is
//! rejected with an `input_ack`; a line with NO valid MAC gets NO per-line
//! ack, only the aggregated `input_rejected` (bounded ingress). Only an
//! authenticated frame can advance `n` or the epoch.

use std::collections::{HashSet, VecDeque};
use std::io::Read as _;
// A raw descriptor. Off unix there are none, so the unix-only readers below are stubs that
// refuse (chela#1178 T4); the alias keeps their signatures identical.
#[cfg(unix)]
use std::os::unix::io::RawFd;
#[cfg(not(unix))]
pub type RawFd = i32;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::INPUT_LINE_MAX_BYTES;

/// Overwrite key material with volatile writes so the compiler cannot elide
/// the wipe as a dead store.
pub(crate) fn wipe(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusive reference.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// The session key K: 32 random bytes, wiped on drop. Never printed: `Debug`
/// is redacted and the bytes are only reachable inside this module.
pub struct SessionKey([u8; 32]);

impl SessionKey {
    #[cfg(test)]
    pub(crate) fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Generate from the OS CSPRNG (`/dev/urandom`). An unreadable urandom is
    /// an ERROR, not a downgrade: this key MACs approval answers and
    /// user-origin commands, and a time+pid hash is guessable in seconds by
    /// any same-uid process — the cheap forgery the HMAC exists to block.
    /// (oauth.rs's time+pid fallback is not precedent: an oauth token forgery
    /// needs the provider to accept it; a session-key forgery is accepted by
    /// OUR kernel.)
    ///
    /// # Errors
    /// The I/O error from the urandom read, unchanged.
    pub fn generate() -> std::io::Result<Self> {
        let mut buffer = [0u8; 32];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut buffer)?;
        let key = Self(buffer);
        wipe(&mut buffer);
        Ok(key)
    }

    /// chela#651 P1c 3b: an HMAC-SHA256 of `message` under K, separated from
    /// frame MACs by `domain` and a NUL (a frame MAC covers canonical JSON,
    /// which never starts that way), so kernel state the agent can write (the
    /// `read-pin`) is authenticated without K leaving this type.
    #[must_use]
    pub fn seal(&self, domain: &str, message: &[u8]) -> [u8; 32] {
        let mut sealed = Vec::with_capacity(domain.len() + 1 + message.len());
        sealed.extend_from_slice(domain.as_bytes());
        sealed.push(0);
        sealed.extend_from_slice(message);
        hmac_sha256(&self.0, &sealed)
    }

    fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Base64 (standard alphabet, padded) for the client's `auth_init` line.
    #[must_use]
    pub fn base64(&self) -> String {
        base64_encode(&self.0)
    }

    /// Writes the client's `auth_init` line in one write, then wipes both copies of K (chela#471).
    ///
    /// # Errors
    /// The write error.
    pub fn write_auth_init(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        let mut key = self.base64().into_bytes();
        let mut line = Vec::with_capacity(AUTH_INIT_MAX_BYTES); // it never grows: no stray copy
        line.extend_from_slice(br#"{"type":"auth_init","key":""#);
        line.extend_from_slice(&key);
        line.extend_from_slice(b"\"}\n");
        let sent = out.write_all(&line).and_then(|()| out.flush());
        wipe(&mut key);
        wipe(&mut line);
        sent
    }

    /// Decode a base64 `auth_init` key payload (exactly 32 bytes).
    #[must_use]
    pub fn from_base64(text: &str) -> Option<Self> {
        let mut bytes = base64_decode(text)?;
        let key = <[u8; 32]>::try_from(bytes.as_slice()).ok().map(Self);
        wipe(&mut bytes);
        key
    }
}

impl Drop for SessionKey {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl std::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionKey(<redacted>)")
    }
}

/// The `auth_init` line the client sends as the FIRST stdin line:
/// `{"type":"auth_init","key":"<44-char base64>"}` (~70 bytes).
pub const AUTH_INIT_MAX_BYTES: usize = 256;

/// Off unix there is no `poll(2)` on a raw fd, so this always fails closed.
///
/// # Errors
/// Always `ErrorKind::Unsupported` (chela#1211).
#[cfg(not(unix))]
pub fn wait_readable(_fd: RawFd, _timeout: std::time::Duration) -> std::io::Result<bool> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "poll(2) on a raw fd unsupported on this OS (chela#1178 T4)",
    ))
}

/// Unix: `poll(2)` on `fd`.
///
/// # Errors
/// The `poll(2)` error.
#[cfg(unix)]
pub fn wait_readable(fd: RawFd, timeout: std::time::Duration) -> std::io::Result<bool> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let millis = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
    // SAFETY: one valid pollfd, count 1.
    match unsafe { libc::poll(&mut pfd, 1, millis) } {
        0 => Ok(false),
        rc if rc > 0 => Ok(true),
        _ => Err(std::io::Error::last_os_error()),
    }
}

/// Read exactly one bounded line (the `auth_init` handshake) from the RAW fd,
/// one byte per `read(2)` after `poll(2)` reports it readable — no userspace
/// buffer, so nothing past the newline is consumed and an idle open pipe hits
/// the deadline instead of blocking forever. The line buffer is wiped before
/// return.
///
/// # Errors
/// Timeout, EOF, oversize line, read/poll error, or a malformed envelope —
/// each named; the caller exits non-zero and creates no session.
#[cfg(not(unix))]
pub fn read_auth_init(_fd: RawFd, _timeout: std::time::Duration) -> Result<SessionKey, String> {
    Err("auth_init: raw-fd handshake unsupported on this OS (chela#1178 T4)".to_string())
}

/// Unix: the bounded raw-fd handshake read described above.
///
/// # Errors
/// As above.
#[cfg(unix)]
pub fn read_auth_init(fd: RawFd, timeout: std::time::Duration) -> Result<SessionKey, String> {
    let deadline = std::time::Instant::now() + timeout;
    let mut line = [0u8; AUTH_INIT_MAX_BYTES];
    let mut len = 0usize;
    let result = loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        match wait_readable(fd, remaining) {
            Ok(true) => {}
            Ok(false) => {
                break Err(format!(
                    "auth_init timeout: no key arrived within {} s",
                    timeout.as_secs()
                ))
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => break Err(format!("auth_init poll error: {error}")),
        }
        let mut byte = 0u8;
        // SAFETY: reads at most one byte into a valid local.
        let n = unsafe { libc::read(fd, std::ptr::addr_of_mut!(byte).cast(), 1) };
        if n < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break Err(format!("auth_init read error: {error}"));
        }
        if n == 0 {
            break Err("auth_init: stdin closed before the key arrived".to_string());
        }
        if byte == b'\n' {
            break parse_auth_init_line(&String::from_utf8_lossy(&line[..len]));
        }
        if len == AUTH_INIT_MAX_BYTES {
            break Err(format!(
                "auth_init line over {AUTH_INIT_MAX_BYTES} bytes — not an auth_init envelope"
            ));
        }
        line[len] = byte;
        len += 1;
    };
    wipe(&mut line);
    result
}

/// Parse and validate the `auth_init` line (unit-testable seam). The decoded
/// key string is wiped after use; errors never echo the key.
///
/// # Errors
/// Names what is wrong with the envelope.
pub fn parse_auth_init_line(line: &str) -> Result<SessionKey, String> {
    #[derive(Deserialize)]
    struct AuthInitLine {
        #[serde(rename = "type")]
        kind: String,
        key: String,
    }
    let mut parsed: AuthInitLine = serde_json::from_str(line.trim())
        .map_err(|_| "auth_init is not a valid JSON envelope".to_string())?;
    let key = if parsed.kind == "auth_init" {
        SessionKey::from_base64(&parsed.key)
            .ok_or_else(|| "auth_init key must be 32 bytes base64-encoded (44 chars)".to_string())
    } else {
        Err(format!(
            "first stdin line must be auth_init, got type {:?}",
            parsed.kind
        ))
    };
    // SAFETY: zero bytes keep the String valid UTF-8.
    wipe(unsafe { parsed.key.as_bytes_mut() });
    key
}

/// The canonical deterministic serialiser (P1b 2): sorted keys, no
/// insignificant whitespace, serde_json string escaping (non-ASCII as raw
/// UTF-8, not `\u` escapes — a non-Rust signer must match that, e.g. python
/// `ensure_ascii=False`), integers as integers. ONE implementation shared by
/// signer and verifier so the bytes match exactly (Warden O21).
#[must_use]
pub fn canonical_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        serde_json::Value::String(k.clone()),
                        canonical_json(&map[k])
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        serde_json::Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        other => other.to_string(),
    }
}

/// HMAC-SHA256 (RFC 2104) over the workspace sha2 crate — no new dependency.
#[must_use]
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > key_block.len() {
        key_block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let inner_digest = Sha256::new()
        .chain_update(ipad)
        .chain_update(message)
        .finalize();
    let out = Sha256::new()
        .chain_update(opad)
        .chain_update(inner_digest)
        .finalize();
    wipe(&mut key_block);
    wipe(&mut ipad);
    wipe(&mut opad);
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

/// Constant-time MAC comparison (no early exit over 32 fixed bytes).
fn macs_equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter()
        .zip(b.iter())
        .fold(0u8, |diff, (x, y)| diff | (x ^ y))
        == 0
}

/// The authenticated header of a frame. A hello carries only the epoch it
/// saw; every other frame carries its client id, epoch and per-epoch counter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameHeader {
    Hello { epoch_seen: u64 },
    Work { id: String, epoch: u64, n: u64 },
}

/// A reference to exact bytes handed over by the sender of a framed prompt.
/// The consumer must still read and verify the file's contents.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PromptFile {
    pub path: String,
    pub sha256: String,
    pub name: String,
}

/// An authenticated, in-epoch frame, ready for demux routing.
#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    pub kind: FrameKind,
    pub header: FrameHeader,
    /// The frame's members WITHOUT `mac`.
    pub payload: serde_json::Map<String, serde_json::Value>,
}

impl Frame {
    /// The client id (absent on `attach_hello`).
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        match &self.header {
            FrameHeader::Work { id, .. } => Some(id),
            FrameHeader::Hello { .. } => None,
        }
    }

    /// Staged file references in an admitted prompt, in client order.
    #[must_use]
    pub fn files(&self) -> Vec<PromptFile> {
        self.parse_files().unwrap_or_default()
    }

    /// Only prompts take `files`; absence is valid, but a present member must
    /// be a non-empty array of well-formed file references.
    pub(crate) fn parse_files(&self) -> Option<Vec<PromptFile>> {
        let Some(value) = self.payload.get("files") else {
            return Some(Vec::new());
        };
        let items = value.as_array()?;
        if self.kind != FrameKind::Prompt || !(1..=10).contains(&items.len()) {
            return None;
        }
        items
            .iter()
            .map(|item| {
                // Serde also accepts tuple-shaped input for a struct; the wire requires objects.
                if !item.is_object() {
                    return None;
                }
                let file = PromptFile::deserialize(item).ok()?;
                (std::path::Path::new(&file.path).is_absolute()
                    && file.path.len() <= 4096
                    && !file.path.contains('\0')
                    && !file.name.trim().is_empty()
                    && file.name.len() <= 255
                    && !file.name.chars().any(char::is_control)
                    && file.sha256.len() == 64
                    && file
                        .sha256
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
                .then_some(file)
            })
            .collect()
    }

    /// The client's frame number (0 on `attach_hello`).
    #[must_use]
    pub fn n(&self) -> u64 {
        match &self.header {
            FrameHeader::Work { n, .. } => *n,
            FrameHeader::Hello { .. } => 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    Prompt,
    Interrupt,
    ApprovalAnswer,
    UserShell,
    ReadFile,
    ExternalEdit,
    Share,
    PlanDecision,
    /// chela#51: switch the active model between turns; answered by `model_switch_result`.
    SetModel,
    /// chela#609: a chat command (`COMMAND_NAMES`); answered by `command_reply`.
    Command,
    /// chela#609: text for the running turn, or a prompt if the turn cannot take it
    /// (unless `only_this_reply` is true). In the work queue: legacy steers a turn left over.
    Steer,
    End,
    AttachHello,
}

impl FrameKind {
    fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "prompt" => Self::Prompt,
            "interrupt" => Self::Interrupt,
            "approval_answer" => Self::ApprovalAnswer,
            "user_shell" => Self::UserShell,
            "read_file" => Self::ReadFile,
            "external_edit" => Self::ExternalEdit,
            "share" => Self::Share,
            "plan_decision" => Self::PlanDecision,
            "set_model" => Self::SetModel,
            "command" => Self::Command,
            "steer" => Self::Steer,
            "end" => Self::End,
            "attach_hello" => Self::AttachHello,
            _ => return None,
        })
    }
}

/// Why an AUTHENTICATED input was rejected — the `input_ack.reason` /
/// `attach_rejected.reason` wire values (snake_case). Unauthenticated lines
/// never get a reason; they only feed the aggregate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectReason {
    /// Unknown frame type, missing `id`, or a payload the route cannot use.
    Malformed,
    /// Valid MAC but `n` is not above the last accepted one in this epoch.
    Replay,
    /// Valid MAC, duplicate `id`.
    Duplicate,
    /// The frame's `epoch` is not the current one.
    StaleAttach,
    /// `attach_hello` with a valid MAC but `epoch_seen != epoch`.
    StaleHello,
    /// The 64-entry work queue is full.
    QueueFull,
    /// The session ended before this queued work ran, or a steer was dropped.
    NotDelivered,
    /// A `steer` scoped to this reply cannot enter the running turn's inbox.
    SteerUnavailable,
    /// An `interrupt` arrived while no turn was running.
    NoTurnRunning,
    /// A P1b–P1d frame type that this build does not route yet.
    UnsupportedInThisPhase,
    /// User-authority frames, including `steer`, require `--approval-channel`.
    NoHumanChannel,
    /// chela#651 P1b: an `approval_answer` names no pending request (stale,
    /// withdrawn after a timeout or interrupt, or already answered).
    UnknownRequest,
    /// chela#651 P1b: an `approval_answer`'s `action_hash` does not match the
    /// pending request's; the request stays pending.
    ActionMismatch,
    /// chela#651 P1d-2: a step decision the step's status does not allow (a retry
    /// of a step that has not failed, a cancel of a terminal step).
    InvalidTransition,
    /// chela#51: a frame whose kind this session does not let the client use
    /// (today `set_model` without `--approval-channel`; see `set_model_permitted`).
    NotPermitted,
}

/// What the verifier did with one input line.
#[derive(Debug, Clone, PartialEq)]
pub enum Verified {
    /// Authenticated and in-epoch: route it.
    Frame(Frame),
    /// Authenticated but rejected — ack with this reason.
    Rejected {
        id: Option<String>,
        reason: RejectReason,
    },
    /// Unauthenticated or malformed — NO per-line ack; feed the aggregate.
    Unauthenticated,
}

/// How many recent ids the duplicate check remembers (FIFO). An id older than
/// this still cannot replay within its epoch: its `n` is below `next_n`.
const SEEN_ID_CAPACITY: usize = super::WORK_QUEUE_CAPACITY * 8;

/// Per-session verifier state: K, the current epoch, the per-epoch counter,
/// and the bounded FIFO of recently seen ids.
pub struct FrameVerifier {
    key: SessionKey,
    epoch: u64,
    next_n: u64,
    seen_order: VecDeque<String>,
    seen: HashSet<String>,
}

impl FrameVerifier {
    #[must_use]
    pub fn new(key: SessionKey) -> Self {
        Self {
            key,
            epoch: 0,
            next_n: 1,
            seen_order: VecDeque::new(),
            seen: HashSet::new(),
        }
    }

    /// The current epoch (an accepted `attach_hello` bumps it).
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Verify ONE line. Line length is checked FIRST (before parse or MAC).
    pub fn verify_line(&mut self, line: &str) -> Verified {
        if line.len() > INPUT_LINE_MAX_BYTES {
            return Verified::Unauthenticated;
        }
        let Ok(serde_json::Value::Object(mut payload)) = serde_json::from_str(line) else {
            return Verified::Unauthenticated;
        };
        let Some(serde_json::Value::String(mac_text)) = payload.remove("mac") else {
            return Verified::Unauthenticated;
        };
        let Some(mac) = base64_decode(&mac_text).and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
            return Verified::Unauthenticated;
        };
        let canonical = canonical_json(&serde_json::Value::Object(payload.clone()));
        if !macs_equal(&mac, &hmac_sha256(self.key.bytes(), canonical.as_bytes())) {
            return Verified::Unauthenticated;
        }
        // Authenticated from here on — every later rejection IS acked.
        let field = |name: &str| payload.get(name).and_then(serde_json::Value::as_u64);
        let id = payload
            .get("id")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        let kind = payload
            .get("type")
            .and_then(serde_json::Value::as_str)
            .and_then(FrameKind::parse);
        let Some(kind) = kind else {
            return Verified::Rejected {
                id,
                reason: RejectReason::Malformed,
            };
        };
        if kind == FrameKind::AttachHello {
            return match field("epoch_seen") {
                Some(epoch_seen) if epoch_seen == self.epoch => Verified::Frame(Frame {
                    kind,
                    header: FrameHeader::Hello { epoch_seen },
                    payload,
                }),
                _ => Verified::Rejected {
                    id: None,
                    reason: RejectReason::StaleHello,
                },
            };
        }
        let Some(id) = id else {
            return Verified::Rejected {
                id: None,
                reason: RejectReason::Malformed,
            };
        };
        let reject = |reason| Verified::Rejected {
            id: Some(id.clone()),
            reason,
        };
        if field("epoch") != Some(self.epoch) {
            return reject(RejectReason::StaleAttach);
        }
        let n = match field("n") {
            Some(n) if n >= self.next_n => n,
            _ => return reject(RejectReason::Replay),
        };
        if self.seen.contains(&id) {
            return reject(RejectReason::Duplicate);
        }
        self.remember(id.clone());
        self.next_n = n + 1;
        Verified::Frame(Frame {
            kind,
            header: FrameHeader::Work {
                id,
                epoch: self.epoch,
                n,
            },
            payload,
        })
    }

    fn remember(&mut self, id: String) {
        if self.seen_order.len() == SEEN_ID_CAPACITY {
            if let Some(oldest) = self.seen_order.pop_front() {
                self.seen.remove(&oldest);
            }
        }
        self.seen.insert(id.clone());
        self.seen_order.push_back(id);
    }

    /// A hello was ACCEPTED: open a new epoch, reset the counter.
    pub fn accept_hello(&mut self) {
        self.epoch += 1;
        self.next_n = 1;
    }
}

/// Sign a frame (the CLIENT side: chela-tui with `--answer-approvals`, and tests).
#[must_use]
pub fn sign_frame(key: &SessionKey, frame: &serde_json::Value) -> String {
    let mut unsigned = frame.clone();
    if let serde_json::Value::Object(map) = &mut unsigned {
        map.remove("mac");
    }
    let mac = hmac_sha256(key.bytes(), canonical_json(&unsigned).as_bytes());
    if let serde_json::Value::Object(map) = &mut unsigned {
        map.insert(
            "mac".to_string(),
            serde_json::Value::String(base64_encode(&mac)),
        );
    }
    unsigned.to_string()
}

/// Standard base64 (RFC 4648, padded) — enough for keys and MACs; avoids a
/// dependency for two call sites.
#[must_use]
pub fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(triple >> 18) as usize & 63] as char);
        out.push(TABLE[(triple >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(triple >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[triple as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Strict inverse of [`base64_encode`]: the length must be a multiple of 4,
/// every byte must be in the alphabet, and `=` may appear only as the final
/// one or two characters of the LAST quad (`x=` alone, or `==`). `None`
/// otherwise.
#[must_use]
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some(u32::from(byte - b'A')),
            b'a'..=b'z' => Some(u32::from(byte - b'a' + 26)),
            b'0'..=b'9' => Some(u32::from(byte - b'0' + 52)),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let quads = bytes.len() / 4;
    let mut out = Vec::with_capacity(quads * 3);
    for (index, quad) in bytes.chunks(4).enumerate() {
        let last = index + 1 == quads;
        let pad3 = quad[3] == b'=';
        let pad2 = quad[2] == b'=';
        if (pad3 || pad2) && !last || (pad2 && !pad3) {
            return None;
        }
        let triple = (value(quad[0])? << 18)
            | (value(quad[1])? << 12)
            | (if pad2 { 0 } else { value(quad[2])? } << 6)
            | if pad3 { 0 } else { value(quad[3])? };
        out.push((triple >> 16) as u8);
        if !pad2 {
            out.push((triple >> 8) as u8);
        }
        if !pad3 {
            out.push(triple as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SessionKey {
        SessionKey::new([7u8; 32])
    }

    /// chela#471: the client's first line is one write that chela reads back as the same key.
    #[test]
    fn the_client_writes_the_auth_init_line_chela_reads() {
        let mut out = Vec::new();
        key().write_auth_init(&mut out).unwrap();
        let line = String::from_utf8(out).unwrap();
        assert!(line.len() <= AUTH_INIT_MAX_BYTES && line.matches('\n').count() == 1);
        let read = parse_auth_init_line(&line).unwrap();
        assert_eq!(read.0, key().0);
    }

    fn signed_frame(kind: &str, id: &str, epoch: u64, n: u64) -> String {
        let value = serde_json::json!({
            "type": kind,
            "id": id,
            "epoch": epoch,
            "n": n,
        });
        sign_frame(&key(), &value)
    }

    fn hello(epoch_seen: u64, nonce: &str) -> String {
        sign_frame(
            &key(),
            &serde_json::json!({"type": "attach_hello", "epoch_seen": epoch_seen, "nonce_c": nonce}),
        )
    }

    fn reason_of(verified: Verified) -> RejectReason {
        match verified {
            Verified::Rejected { reason, .. } => reason,
            other => panic!("expected Rejected, got {other:?}"),
        }
    }

    #[test]
    fn steer_scope_is_authenticated_and_preserved() {
        let value = serde_json::json!({"type":"steer", "id":"s", "epoch":0, "n":1, "text":"hi", "only_this_reply":true});
        let mut verifier = FrameVerifier::new(key());
        let signed = sign_frame(&key(), &value);
        let mut changed: serde_json::Value = serde_json::from_str(&signed).unwrap();
        changed["only_this_reply"] = false.into();
        assert!(matches!(
            verifier.verify_line(&changed.to_string()),
            Verified::Unauthenticated
        ));
        let Verified::Frame(frame) = verifier.verify_line(&signed) else {
            panic!("signed steer was refused");
        };
        assert_eq!(frame.payload["only_this_reply"], true);

        // An explicit `false` is signed as sent, not as if it had been left out.
        let mut value = value;
        value["only_this_reply"] = false.into();
        let mut stripped: serde_json::Value =
            serde_json::from_str(&sign_frame(&key(), &value)).unwrap();
        stripped.as_object_mut().unwrap().remove("only_this_reply");
        let mut verifier = FrameVerifier::new(key());
        assert!(matches!(
            verifier.verify_line(&stripped.to_string()),
            Verified::Unauthenticated
        ));
    }

    #[test]
    fn canonical_json_sorts_keys_and_strips_whitespace() {
        let value = serde_json::json!({"b": 1, "a": {"d": [2, 1], "c": "x"}});
        assert_eq!(canonical_json(&value), r#"{"a":{"c":"x","d":[2,1]},"b":1}"#);
    }

    /// chela#651 P1c 3b: a seal is an HMAC under K over `domain`, NUL, message,
    /// so it differs per domain and from a frame MAC over the same bytes.
    /// Mutant: seal the bare message.
    #[test]
    fn a_seal_is_domain_separated_from_frame_macs() {
        let key = SessionKey::new([7; 32]);
        let pin = key.seal("chela-read-pin", b"state");
        assert_eq!(pin, hmac_sha256(&[7; 32], b"chela-read-pin\0state"));
        assert_ne!(pin, key.seal("another", b"state"));
        assert_ne!(pin, hmac_sha256(&[7; 32], b"state"));
    }

    #[test]
    fn hmac_sha256_matches_rfc_4231_test_cases_2_and_6() {
        // Test case 2: key "Jefe", data "what do ya want for nothing?".
        let hex = |mac: [u8; 32]| mac.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex(hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test case 6: a 131-byte key (> block size) exercises the key-hash path.
        assert_eq!(
            hex(hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn verify_accepts_signed_frame_strips_mac_and_advances_counter() {
        let mut verifier = FrameVerifier::new(key());
        let line = signed_frame("prompt", "a1", 0, 1);
        match verifier.verify_line(&line) {
            Verified::Frame(frame) => {
                assert_eq!(frame.kind, FrameKind::Prompt);
                assert_eq!(frame.id(), Some("a1"));
                assert!(!frame.payload.contains_key("mac"));
            }
            other => panic!("expected Frame, got {other:?}"),
        }
        assert_eq!(reason_of(verifier.verify_line(&line)), RejectReason::Replay);
    }

    /// chela#651 (Warden r21, F6): a multi-line prompt travels as ONE framed
    /// line (JSON-escaped newlines) and its text comes back byte-for-byte.
    #[test]
    fn a_multi_line_prompt_is_one_framed_line_and_parses_intact() {
        let text = "first line\n  indented second\n\nafter a blank line\ttab ✓";
        let line = sign_frame(
            &key(),
            &serde_json::json!({"type": "prompt", "id": "m1", "epoch": 0, "n": 1, "text": text}),
        );
        assert!(
            !line.contains('\n'),
            "a frame must be a single physical line"
        );
        let mut verifier = FrameVerifier::new(key());
        match verifier.verify_line(&line) {
            Verified::Frame(frame) => {
                assert_eq!(frame.kind, FrameKind::Prompt);
                assert_eq!(
                    frame.payload.get("text").and_then(|t| t.as_str()),
                    Some(text)
                );
            }
            other => panic!("expected Frame, got {other:?}"),
        }
    }

    /// chela#51: a signed `set_model` frame parses to `SetModel` and its `model` is covered
    /// by the MAC (a changed name no longer verifies). Mutant: leave `set_model` out of
    /// `FrameKind::parse` (the frame is then refused `malformed`).
    #[test]
    fn a_set_model_frame_verifies_and_its_model_is_covered_by_the_mac() {
        let value = serde_json::json!(
            {"type": "set_model", "id": "m1", "epoch": 0, "n": 1, "model": "codex/example"}
        );
        let line = sign_frame(&key(), &value);
        match FrameVerifier::new(key()).verify_line(&line) {
            Verified::Frame(frame) => {
                assert_eq!(frame.kind, FrameKind::SetModel);
                assert_eq!(
                    frame.payload.get("model").and_then(|m| m.as_str()),
                    Some("codex/example")
                );
            }
            other => panic!("expected Frame, got {other:?}"),
        }
        let tampered = line.replace("codex/example", "codex/another");
        assert_ne!(tampered, line);
        assert_eq!(
            FrameVerifier::new(key()).verify_line(&tampered),
            Verified::Unauthenticated
        );
    }

    #[test]
    fn not_permitted_is_the_wire_name() {
        assert_eq!(
            serde_json::to_value(RejectReason::NotPermitted).expect("json"),
            "not_permitted"
        );
    }

    #[test]
    fn verify_rejects_wrong_mac_without_ack() {
        let mut verifier = FrameVerifier::new(SessionKey::new([9u8; 32]));
        let line = signed_frame("prompt", "a1", 0, 1);
        assert_eq!(verifier.verify_line(&line), Verified::Unauthenticated);
    }

    #[test]
    fn verify_rejects_duplicate_id() {
        let mut verifier = FrameVerifier::new(key());
        assert!(matches!(
            verifier.verify_line(&signed_frame("prompt", "same", 0, 1)),
            Verified::Frame(_)
        ));
        assert_eq!(
            reason_of(verifier.verify_line(&signed_frame("prompt", "same", 0, 2))),
            RejectReason::Duplicate
        );
    }

    #[test]
    fn verify_rejects_a_future_epoch() {
        let mut verifier = FrameVerifier::new(key());
        assert_eq!(
            reason_of(verifier.verify_line(&signed_frame("prompt", "a1", 7, 1))),
            RejectReason::StaleAttach
        );
    }

    /// The fencing guarantee: a frame that WAS valid under epoch 0 is rejected
    /// once a hello opened epoch 1, and the new epoch's counter starts at 1.
    #[test]
    fn old_epoch_frame_is_rejected_after_a_hello_and_new_epoch_frames_pass() {
        let mut verifier = FrameVerifier::new(key());
        assert!(matches!(
            verifier.verify_line(&signed_frame("prompt", "old-1", 0, 1)),
            Verified::Frame(_)
        ));
        assert!(matches!(
            verifier.verify_line(&hello(0, "n1")),
            Verified::Frame(_)
        ));
        verifier.accept_hello();
        assert_eq!(
            reason_of(verifier.verify_line(&signed_frame("prompt", "old-2", 0, 2))),
            RejectReason::StaleAttach
        );
        assert!(matches!(
            verifier.verify_line(&signed_frame("prompt", "new-1", 1, 1)),
            Verified::Frame(_)
        ));
    }

    #[test]
    fn hello_epoch_handshake_and_staleness() {
        let mut verifier = FrameVerifier::new(key());
        let first = hello(0, "n1");
        match verifier.verify_line(&first) {
            Verified::Frame(frame) => {
                assert_eq!(frame.header, FrameHeader::Hello { epoch_seen: 0 });
            }
            other => panic!("expected Frame, got {other:?}"),
        }
        verifier.accept_hello();
        assert_eq!(verifier.epoch(), 1);
        assert_eq!(
            reason_of(verifier.verify_line(&first)),
            RejectReason::StaleHello
        );
        assert!(matches!(
            verifier.verify_line(&hello(1, "n2")),
            Verified::Frame(_)
        ));
    }

    #[test]
    fn line_length_bound_is_exact_and_checked_before_mac() {
        let mut verifier = FrameVerifier::new(key());
        // Pad a signed frame to EXACTLY the bound: accepted.
        let base = serde_json::json!({"type": "prompt", "id": "x", "epoch": 0, "n": 1, "text": ""});
        let overhead = sign_frame(&key(), &base).len();
        let padded = serde_json::json!({
            "type": "prompt", "id": "x", "epoch": 0, "n": 1,
            "text": "a".repeat(INPUT_LINE_MAX_BYTES - overhead),
        });
        let exact = sign_frame(&key(), &padded);
        assert_eq!(exact.len(), INPUT_LINE_MAX_BYTES);
        assert!(matches!(verifier.verify_line(&exact), Verified::Frame(_)));
        let over = "a".repeat(INPUT_LINE_MAX_BYTES + 1);
        assert_eq!(verifier.verify_line(&over), Verified::Unauthenticated);
    }

    #[test]
    fn seen_ids_stay_bounded_and_evict_oldest_first() {
        let mut verifier = FrameVerifier::new(key());
        let total = SEEN_ID_CAPACITY as u64 + 10;
        for n in 1..=total {
            assert!(matches!(
                verifier.verify_line(&signed_frame("prompt", &format!("id{n}"), 0, n)),
                Verified::Frame(_)
            ));
        }
        assert_eq!(verifier.seen.len(), SEEN_ID_CAPACITY);
        assert!(!verifier.seen.contains("id1"), "oldest evicted first");
        assert!(verifier.seen.contains(&format!("id{total}")));
        // An evicted id still cannot replay: its old n is below next_n.
        assert_eq!(
            reason_of(verifier.verify_line(&signed_frame("prompt", "id1", 0, 1))),
            RejectReason::Replay
        );
    }

    #[test]
    fn auth_init_line_parses() {
        let key = SessionKey::generate().expect("urandom available in tests");
        let line = format!("{{\"type\":\"auth_init\",\"key\":\"{}\"}}", key.base64());
        assert!(parse_auth_init_line(&line).is_ok());
        assert!(parse_auth_init_line("{\"type\":\"nope\",\"key\":\"\"}").is_err());
    }

    #[cfg(unix)]
    fn pipe() -> (RawFd, RawFd) {
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        (fds[0], fds[1])
    }

    #[cfg(unix)]
    fn write_all(fd: RawFd, bytes: &[u8]) {
        let n = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        assert_eq!(n, bytes.len() as isize);
    }

    #[cfg(unix)]
    #[test]
    fn auth_init_times_out_on_an_idle_open_pipe() {
        let (read, write) = pipe();
        let started = std::time::Instant::now();
        let result = read_auth_init(read, std::time::Duration::from_millis(200));
        assert!(result.unwrap_err().contains("timeout"));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        unsafe {
            libc::close(read);
            libc::close(write);
        }
    }

    #[cfg(unix)]
    #[test]
    fn auth_init_rejects_eof_and_oversize_and_leaves_later_bytes_unread() {
        let (read, write) = pipe();
        unsafe { libc::close(write) };
        let eof = read_auth_init(read, std::time::Duration::from_secs(2));
        assert!(eof.unwrap_err().contains("closed"));
        unsafe { libc::close(read) };

        let (read, write) = pipe();
        write_all(write, &[b'a'; AUTH_INIT_MAX_BYTES + 1]);
        let oversize = read_auth_init(read, std::time::Duration::from_secs(2));
        assert!(oversize.unwrap_err().contains("over"));
        unsafe {
            libc::close(read);
            libc::close(write);
        }

        let (read, write) = pipe();
        let key = SessionKey::generate().unwrap();
        let line = format!(
            "{{\"type\":\"auth_init\",\"key\":\"{}\"}}\nNEXT\n",
            key.base64()
        );
        write_all(write, line.as_bytes());
        assert!(read_auth_init(read, std::time::Duration::from_secs(2)).is_ok());
        let mut rest = [0u8; 5];
        let n = unsafe { libc::read(read, rest.as_mut_ptr().cast(), 5) };
        assert_eq!(
            &rest[..n as usize],
            b"NEXT\n",
            "nothing past the newline consumed"
        );
        unsafe {
            libc::close(read);
            libc::close(write);
        }
    }

    #[test]
    fn base64_round_trips_and_rejects_misplaced_padding() {
        let bytes = [0xABu8; 32];
        let encoded = base64_encode(&bytes);
        assert_eq!(encoded.len(), 44);
        assert_eq!(base64_decode(&encoded).unwrap(), bytes.to_vec());
        assert_eq!(base64_decode("QQ==").unwrap(), b"A".to_vec());
        for bad in ["QQ==QQ==", "AA=A", "QQ=", "Q===", "QQ!="] {
            assert!(base64_decode(bad).is_none(), "{bad} must be rejected");
        }
    }

    #[test]
    fn wipe_zeroes_bytes() {
        let mut bytes = [0x5au8; 16];
        wipe(&mut bytes);
        assert_eq!(bytes, [0u8; 16]);
    }
}
