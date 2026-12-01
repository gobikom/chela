//! chela#309/#310: agent discovery via tmux — zero external API dependencies.
//!
//! tmux is ground truth: every agent that can receive a message is a live tmux
//! session, and no registry entry outranks what `tmux list-sessions` says is
//! running RIGHT NOW. The agent YAML files under the (operator-configured)
//! agents directory add name/role/platform metadata, but they only ever
//! ENRICH a live session — a YAML entry whose `tmux_session` is not running
//! is dead weight and is never resolvable.
//!
//! ## YAML subset contract (deliberate, documented)
//!
//! [`parse_agent_yaml`] supports ONLY top-level scalar `key: value` fields —
//! unquoted, single-quoted, or double-quoted. Comment lines, blank lines, and
//! anything else are ignored. This is the actual shape of the workspace's
//! agent YAMLs (`id`, `name`, `role`, `tmux_session`, `preferred_platform`)
//! parsed without adding a `serde_yaml` dependency to a lean crate whose
//! whole budget discipline (see `loc-budget.toml`) argues against one.
//! Nested maps, lists, and multiline scalars are out of scope: they are not
//! read, not rejected loudly, and not silently misinterpreted into a routing
//! decision — [`extract_yaml_field`] only ever matches `key:` at line start,
//! so nested content under a DIFFERENT key never aliases these fields.

use std::collections::HashMap;
use std::path::Path;

/// The one place a tmux command is built (chela#1178 T4 PR-1c). Every agent
/// helper starts here, so the supervision gate cannot be skipped per site.
pub(crate) const TMUX_REFUSED: &str =
    "agent tools are refused on this OS: process-tree supervision is unsupported";

#[cfg(test)]
thread_local! {
    pub(crate) static TMUX_LAUNCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static FORCE_UNSUPPORTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn tmux_supported() -> bool {
    let supported = chela_policy::process_registry::process_tree_supervision_supported();
    #[cfg(test)]
    let supported = supported && !FORCE_UNSUPPORTED.with(std::cell::Cell::get);
    supported
}

/// Refusal as a typed result for entry points that surface it to the model.
pub(crate) fn tmux_gate() -> Result<(), String> {
    if tmux_supported() {
        Ok(())
    } else {
        Err(TMUX_REFUSED.to_string())
    }
}

/// A tmux `Command`, or `Unsupported` before anything is built or spawned.
pub(crate) fn tmux_command() -> std::io::Result<std::process::Command> {
    if !tmux_supported() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            TMUX_REFUSED,
        ));
    }
    #[cfg(test)]
    TMUX_LAUNCHES.with(|c| c.set(c.get() + 1));
    Ok(std::process::Command::new("tmux"))
}

/// One discoverable agent: a live tmux session plus whatever the agent YAML
/// (if any) adds. Serialize directly — `agent_list` renders this as-is.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AgentInfo {
    /// Agent id from YAML when present, else the session name.
    pub id: String,
    /// The live tmux session name — the only address `agent_send` accepts.
    pub session: String,
    /// Human name from YAML (`name:`).
    pub name: Option<String>,
    /// Role from YAML (`role:`).
    pub role: Option<String>,
    /// Platform: classified from the pane's running binary, falling back to
    /// the YAML `preferred_platform` when classification is inconclusive.
    /// `unknown` is a real answer, so this is never absent.
    pub platform: String,
    /// The pane's running binary (`#{pane_current_command}`), lowercased.
    pub command: String,
    /// Best-effort idle heuristic from the pane's last visible line.
    pub idle: bool,
}

/// chela#310: list every agent tmux session with metadata. tmux unavailable
/// or no server running → empty list, never an error (AC L6): a box without
/// tmux has no agents to talk to, which is an answer, not a failure.
pub fn list_agents(agents_dir: Option<&Path>) -> Vec<AgentInfo> {
    let Some(sessions) = tmux_list_sessions() else {
        return Vec::new();
    };
    let yamls = agents_dir.map(load_agent_yamls).unwrap_or_default();

    sessions
        .into_iter()
        .map(|session| {
            // A pane-probe failure here means the session died between
            // list-sessions and display-message (or a transient failure) — a
            // LIVE session vanishing from the roster silently is worse than
            // showing it with unknown facts, so degrade the row, keep the
            // session.
            let command = tmux_pane_command(&session).unwrap_or_default();
            let idle = tmux_is_idle(&session);
            let classified = classify_platform(&command);
            let yaml = yamls.get(&session);
            // YAML preferred_platform is a FALLBACK, never an override: the
            // binary actually running in the pane is the more current fact.
            let platform = if classified == "unknown" {
                yaml.and_then(|y| y.platform.clone())
                    .unwrap_or_else(|| classified.to_string())
            } else {
                classified.to_string()
            };
            AgentInfo {
                id: yaml
                    .map(|y| y.id.clone())
                    .unwrap_or_else(|| session.clone()),
                session: session.clone(),
                name: yaml.and_then(|y| y.name.clone()),
                role: yaml.and_then(|y| y.role.clone()),
                platform,
                command,
                idle,
            }
        })
        .collect()
}

/// chela#309: resolve a target to a live tmux session name, or `None`.
///
/// Resolution order (R2/R3 review contracts, both properties REQUIRED):
/// 1. `target` is itself an exact live session name.
/// 2. `target` matches an agent YAML `id`, whose `tmux_session` is live.
///
/// Property 1 — EXACT MATCH ONLY: a target like `dev` must NOT resolve to
/// `dev-claude`; prefix/selector matching was removed in review R3 because a
/// short prefix could route a keystroke injection to an unintended pane.
/// Property 2 — LIVE-ONLY: a YAML id whose session is not running resolves to
/// `None`; the registry cannot resurrect a dead pane.
pub fn resolve_session(target: &str, agents_dir: Option<&Path>) -> Option<String> {
    let live_sessions = tmux_list_sessions().unwrap_or_default();

    if live_sessions.iter().any(|s| s == target) {
        return Some(target.to_string());
    }
    if let Some(dir) = agents_dir {
        let yamls = load_agent_yamls(dir);
        if let Some(yaml) = yamls.values().find(|y| y.id == target) {
            if live_sessions.iter().any(|s| s == &yaml.tmux_session) {
                return Some(yaml.tmux_session.clone());
            }
        }
    }
    None
}

/// chela#302/#309: the live session this process is running in, or `None`
/// outside tmux (agent_send treats that as "no self-session to refuse").
pub fn self_session() -> Option<String> {
    std::env::var("TMUX").ok().filter(|v| !v.is_empty())?;
    let out = tmux_command()
        .ok()?
        .args(["display-message", "-p", "#{session_name}"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// chela#309: the tmux target spec for a session's ACTIVE pane. `paste-buffer`
/// and `send-keys` need a pane target; a bare session name would hit the
/// session's CURRENT window, which can change between commands — this locks
/// the delivery to the pane that was addressed at resolution time.
pub fn pane_target(session: &str) -> Option<String> {
    let out = tmux_command()
        .ok()?
        .args([
            "display-message",
            "-t",
            session,
            "-p",
            "#{session_name}:#{window_index}.#{pane_index}",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let target = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if target.is_empty() {
        None
    } else {
        Some(target)
    }
}

/// chela#309: the binary running in a session's active pane (lowercased), or
/// `None` — the caller decides whether that is fatal. Also the codex
/// double-Enter trigger: `codex` swallows a single Enter, so delivery sends a
/// second one after a short delay when this returns a `codex` binary.
pub fn pane_command(session: &str) -> Option<String> {
    tmux_pane_command(session)
}

pub(crate) fn tmux_list_sessions() -> Option<Vec<String>> {
    let out = tmux_command()
        .ok()?
        .args(["list-sessions", "-F", "#{session_name}"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect(),
    )
}

#[cfg(test)]
fn tmux_has_session(name: &str) -> bool {
    std::process::Command::new("tmux")
        .args(["has-session", "-t", name])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub(crate) fn tmux_pane_command(session: &str) -> Option<String> {
    let out = tmux_command()
        .ok()?
        .args([
            "display-message",
            "-t",
            session,
            "-p",
            "#{pane_current_command}",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_lowercase())
}

/// Best-effort idle heuristic: the pane's last visible line looks like a
/// prompt (or the pane is empty). Any other content — running output, a
/// spinner, mid-edit text — reads as busy. A capture failure also reads as
/// busy: claiming an agent is idle when its pane could not be inspected is
/// the dangerous direction.
pub(crate) fn tmux_is_idle(session: &str) -> bool {
    let Ok(out) = tmux_command().and_then(|mut c| {
        c.args(["capture-pane", "-t", session, "-p", "-S", "-1"])
            .output()
    }) else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let captured = String::from_utf8_lossy(&out.stdout);
    let last = captured.trim();
    // Prompt terminators across the workspace's shells: `❯`/`>` (starship,
    // custom PS1), `$` (bash/sh), `%` (zsh), `#` (root shell). A pane whose
    // last visible line ends in one of these is showing a prompt, not work
    // in progress. Best-effort by contract — a false "busy" only delays a
    // heuristic flag, never delivery.
    last.is_empty()
        || last.ends_with('❯')
        || last.ends_with('>')
        || last.ends_with('$')
        || last.ends_with('%')
        || last.ends_with('#')
}

/// Classify the platform from the pane's running binary. `unknown` is a real
/// answer — the caller falls back to YAML `preferred_platform` for display.
fn classify_platform(command: &str) -> &'static str {
    let cmd = command.to_lowercase();
    if cmd.contains("chela") {
        "chela"
    } else if cmd.contains("claude") {
        "claude_code"
    } else if cmd.contains("codex") {
        "codex"
    } else {
        "unknown"
    }
}

/// chela#309: the message ceiling in CHARACTERS, shared by the tool and its
/// tests (the test asserting the cut used to re-hardcode the number — a
/// production change would have silently kept it green).
pub(crate) const AGENT_SEND_MAX_CHARS: usize = 10_000;

/// chela#309: cap a string at its first `max_chars` CHARACTERS. A
/// char-boundary snap-back, not a byte slice — a byte cut mid-codepoint
/// would corrupt the tail of every message containing non-ASCII.
pub(crate) fn truncate_chars(text: &str, max_chars: usize) -> std::borrow::Cow<'_, str> {
    if text.chars().count() <= max_chars {
        return std::borrow::Cow::Borrowed(text);
    }
    std::borrow::Cow::Owned(text.chars().take(max_chars).collect())
}

/// chela#309: named-buffer tmux delivery, checked at every step.
///
/// The sequence mirrors `inject_into_tmux` (chela#302) with the R2 hardening:
/// a NAMED per-send buffer (`chela-send-{uuid}` + `paste-buffer -d`) instead
/// of the shared buffer, and every command's exit status gates the next. Any
/// failure returns `delivered:false` naming the step AND the target, so
/// log-only consumers see where and to whom without the JSON envelope.
pub(crate) fn tmux_deliver_named(target: &str, text: &str, uuid: &str) -> Result<(), String> {
    let buf = format!("chela-send-{uuid}");
    let mut load_cmd = tmux_command().map_err(|_| TMUX_REFUSED.to_string())?;
    let load = load_cmd
        .args(["load-buffer", "-b", &buf, "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|_| {
            format!("tmux load-buffer failed to spawn (target {target}) — is tmux installed?")
        })
        .and_then(|mut child| {
            use std::io::Write as _;
            let write = child
                .stdin
                .take()
                .ok_or_else(|| format!("tmux load-buffer stdin unavailable (buffer {buf})"))
                .and_then(|mut piped| {
                    piped
                        .write_all(text.as_bytes())
                        .map_err(|e| format!("tmux load-buffer write failed (buffer {buf}): {e}"))
                });
            // The stdin handle must be DROPPED before wait(): `load-buffer -`
            // reads until EOF, and a still-open pipe means tmux never exits —
            // a deadlock this closure's shape exists to prevent.
            write?;
            child
                .wait()
                .map_err(|e| format!("tmux load-buffer wait failed (buffer {buf}): {e}"))
        });
    let load = load?;
    if !load.success() {
        return Err(format!(
            "tmux load-buffer exited non-zero (buffer {buf}, target {target})"
        ));
    }

    let paste = tmux_command()
        .map_err(|_| TMUX_REFUSED.to_string())?
        .args(["paste-buffer", "-d", "-b", &buf, "-t", target])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|_| format!("tmux paste-buffer failed to run (target {target})"))?;
    if !paste.success() {
        // `-d` only deletes on a successful paste; a failed one can leak the
        // named buffer. Best-effort cleanup — never masks the real error.
        if let Ok(mut cleanup) = tmux_command() {
            let _ = cleanup
                .args(["delete-buffer", "-b", &buf])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
        return Err(format!(
            "tmux paste-buffer failed (buffer {buf}, target {target}) — session may have disappeared"
        ));
    }

    // Separate Enter after a delay, per the skill's race findings: a buffered
    // newline is literal text to a bracketed-paste TUI, not a submit.
    std::thread::sleep(std::time::Duration::from_millis(500));
    let enter = tmux_command()
        .map_err(|_| TMUX_REFUSED.to_string())?
        .args(["send-keys", "-t", target, "Enter"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|_| format!("tmux send-keys failed to run (target {target})"))?;
    if !enter.success() {
        return Err(format!(
            "tmux send-keys Enter failed (target {target}) — session may have disappeared"
        ));
    }
    Ok(())
}

/// chela#309: a per-send unique id — buffer name and reply dir in one, so a
/// delivery and its reply path are correlatable from the tool result alone.
pub(crate) fn send_uuid() -> String {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    format!(
        "{}-{:x}-{}",
        t.as_secs(),
        t.subsec_nanos(),
        std::process::id()
    )
}

/// Parsed top-level fields of one agent YAML. See the module docs for the
/// subset contract.
#[derive(Debug, Clone)]
struct AgentYaml {
    id: String,
    name: Option<String>,
    role: Option<String>,
    tmux_session: String,
    platform: Option<String>,
}

/// Load every parseable `*.yaml` / `*.yml` in `dir`, keyed by `tmux_session`.
/// Missing dir, unreadable entries, and unparseable files are skipped —
/// enrichment is optional by contract (agent_list works with zero YAMLs).
fn load_agent_yamls(dir: &Path) -> HashMap<String, AgentYaml> {
    let mut map = HashMap::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return map;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let is_yaml = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e == "yaml" || e == "yml");
        if is_yaml {
            if let Some(yaml) = parse_agent_yaml(&path) {
                map.insert(yaml.tmux_session.clone(), yaml);
            }
        }
    }
    map
}

fn parse_agent_yaml(path: &Path) -> Option<AgentYaml> {
    let content = std::fs::read_to_string(path).ok()?;
    let id = extract_yaml_field(&content, "id")?;
    let tmux_session = extract_yaml_field(&content, "tmux_session").unwrap_or_else(|| id.clone());
    Some(AgentYaml {
        id,
        name: extract_yaml_field(&content, "name"),
        role: extract_yaml_field(&content, "role"),
        tmux_session,
        platform: extract_yaml_field(&content, "preferred_platform"),
    })
}

/// Strip a trailing `# comment` from a YAML scalar. Only a `#` that begins a
/// comment — preceded by whitespace or at value start, and OUTSIDE quotes —
/// starts a comment; `#` inside quotes or glued to the value (`v#x`) is data.
fn strip_yaml_comment(value: &str) -> &str {
    let bytes = value.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double => {
                let boundary = i == 0 || bytes[i - 1].is_ascii_whitespace();
                if boundary {
                    return value[..i].trim_end();
                }
            }
            _ => {}
        }
    }
    value
}

/// Extract a top-level scalar `key: value` field (see module docs for the
/// subset contract). Unquoted, `'single'`, and `"double"` quoted values are
/// supported; trailing comments are stripped; empty values are absent.
fn extract_yaml_field(content: &str, key: &str) -> Option<String> {
    for line in content.lines() {
        // TOP-LEVEL ONLY: match `key:` at column 0, never after indentation.
        // The subset contract (module docs) promises nested content under a
        // different parent key can never alias these routing fields — a nested
        // `metadata:\n  tmux_session: other` must not hijack an id-addressed
        // send. trim_start() would make that promise false.
        if !line.starts_with(key) {
            continue;
        }
        let Some(rest) = line.strip_prefix(key) else {
            continue;
        };
        let Some(value) = rest.strip_prefix(':') else {
            continue;
        };
        let v = strip_yaml_comment(value.trim())
            .trim()
            .trim_matches('\'')
            .trim_matches('"');
        if !v.is_empty() {
            return Some(v.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    // Every tmux-touching test holds `crate::test_env_lock()`: they share one
    // process-wide env with lib.rs's agent_send tests, whose private server
    // (chela#638) points TMUX_TMPDIR elsewhere for the life of a test.

    fn tmux_available() -> bool {
        std::process::Command::new("tmux")
            .arg("display-message")
            .arg("-p")
            .arg("#{session_name}")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    /// A UNIQUE session name: tmux `-t` does prefix matching, so a test
    /// session must never be a prefix of another live session's name (nor
    /// vice versa) — otherwise `has-session -t` can answer for the wrong
    /// session. The fixed suffix keeps names distinct from every real agent.
    fn unique_session(label: &str) -> String {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        format!(
            "chela-agents-test-{label}-{}-{}",
            t.as_secs(),
            t.subsec_nanos()
        )
    }

    fn create_session(name: &str) {
        let ok = std::process::Command::new("tmux")
            .args([
                "new-session",
                "-d",
                "-s",
                name,
                "-x",
                "80",
                "-y",
                "24",
                "sleep",
                "300",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(ok, "failed to create tmux test session {name}");
    }

    fn kill_session(name: &str) {
        let _ = std::process::Command::new("tmux")
            .args(["kill-session", "-t", name])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "chela-agents-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    // ---- pure-function tests (no tmux, no filesystem) ----

    #[test]
    fn classify_platform_matches_command_families() {
        assert_eq!(classify_platform("chela"), "chela");
        assert_eq!(classify_platform("Claude"), "claude_code");
        assert_eq!(classify_platform("CODEX"), "codex");
        assert_eq!(classify_platform("vim"), "unknown");
        assert_eq!(classify_platform(""), "unknown");
    }

    #[test]
    fn extract_yaml_field_reads_the_documented_subset() {
        let doc = "# leading comment\nid: dev-claude\nname: \"Dev Claude\"  # trailing\n\
                   role: 'Implementation'\ntmux_session: dev-claude\npreferred_platform: claude\n\n";
        assert_eq!(extract_yaml_field(doc, "id").as_deref(), Some("dev-claude"));
        assert_eq!(
            extract_yaml_field(doc, "name").as_deref(),
            Some("Dev Claude")
        );
        assert_eq!(
            extract_yaml_field(doc, "role").as_deref(),
            Some("Implementation")
        );
        assert_eq!(
            extract_yaml_field(doc, "tmux_session").as_deref(),
            Some("dev-claude")
        );
        assert_eq!(
            extract_yaml_field(doc, "preferred_platform").as_deref(),
            Some("claude")
        );
    }

    #[test]
    fn extract_yaml_field_ignores_nested_keys_entirely() {
        // The subset contract's security claim: a nested map under a
        // DIFFERENT parent key must never alias a routing field. A YAML
        // planted in the agents dir with `metadata:\n  tmux_session: victim`
        // must not redirect an id-addressed send (found by two review agents
        // independently — trim_start() made the documented promise false).
        let doc = "id: real-agent\ntmux_session: real-sess\nmetadata:\n  id: attacker\n  tmux_session: victim-session\n";
        assert_eq!(extract_yaml_field(doc, "id").as_deref(), Some("real-agent"));
        assert_eq!(
            extract_yaml_field(doc, "tmux_session").as_deref(),
            Some("real-sess")
        );
    }

    #[test]
    fn extract_yaml_field_handles_missing_and_malformed() {
        // Missing key, empty value, and a key that is only a PREFIX of the
        // line's leading token must all read as absent.
        let doc = "empty:\nother:\nidx-ray: not-the-key-id\nid: real\n";
        assert_eq!(extract_yaml_field(doc, "missing"), None);
        assert_eq!(extract_yaml_field(doc, "empty"), None);
        assert_eq!(extract_yaml_field(doc, "id").as_deref(), Some("real"));
        assert_eq!(extract_yaml_field("", "id"), None);
    }

    #[test]
    fn parse_agent_yaml_defaults_tmux_session_to_id() {
        let dir = temp_dir("yaml-default");
        std::fs::write(dir.join("a.yaml"), "id: dev-x\nname: Dev X\n").expect("write yaml");
        let yaml = parse_agent_yaml(&dir.join("a.yaml")).expect("parses");
        assert_eq!(yaml.id, "dev-x");
        assert_eq!(yaml.tmux_session, "dev-x");
        assert_eq!(yaml.name.as_deref(), Some("Dev X"));
        assert_eq!(yaml.role, None);

        // No `id:` → not a usable agent YAML at all.
        std::fs::write(dir.join("b.yaml"), "name: No Id\n").expect("write yaml");
        assert!(parse_agent_yaml(&dir.join("b.yaml")).is_none());
    }

    #[test]
    fn load_agent_yamls_skips_non_yaml_and_keys_by_session() {
        let dir = temp_dir("yaml-load");
        std::fs::write(
            dir.join("one.yaml"),
            "id: agent-one\ntmux_session: sess-one\n",
        )
        .expect("write");
        std::fs::write(
            dir.join("two.yml"),
            "id: agent-two\ntmux_session: sess-two\n",
        )
        .expect("write");
        std::fs::write(dir.join("notes.txt"), "not yaml\n").expect("write");

        let map = load_agent_yamls(&dir);
        assert_eq!(map.len(), 2, "txt skipped, yaml+yml both loaded");
        assert!(map.contains_key("sess-one"));
        assert!(map.contains_key("sess-two"));

        let missing = load_agent_yamls(&dir.join("does-not-exist"));
        assert!(missing.is_empty(), "missing dir is not an error");
    }

    // ---- tmux-integration tests (skipped without a server) ----

    #[test]
    fn list_agents_without_tmux_reports_none_available() {
        let _lock = crate::test_env_lock();
        // chela#638: a controlled EMPTY socket, never the default one — an
        // ambient server's sessions would otherwise be listed and captured.
        let _no_server = crate::PrivateTmux::no_server();
        assert!(!tmux_available(), "no server behind the private socket");
        let agents = list_agents(None);
        assert!(agents.is_empty(), "no server → empty list, not panic");
    }

    #[test]
    fn resolve_and_delivery_paths_on_a_live_test_session() {
        let _lock = crate::test_env_lock();
        let Some(_tmux) = crate::PrivateTmux::start() else {
            eprintln!("SKIP: tmux not installed — resolve/live-path tests");
            return;
        };
        let name = unique_session("resolve");
        create_session(&name);

        // Resolution: exact live name resolves to itself.
        assert_eq!(
            resolve_session(&name, None),
            Some(name.clone()),
            "live exact session must resolve"
        );

        // Resolution: a prefix of the live name must NOT resolve.
        assert_eq!(
            resolve_session(&name[..name.len() - 1], None),
            None,
            "prefix must not resolve (exact-match contract)"
        );

        // Pane target + command shapes used by delivery.
        assert!(pane_target(&name).is_some());
        assert_eq!(pane_command(&name).as_deref(), Some("sleep"));

        // Enrichment: YAML maps this agent id → the live session.
        let dir = temp_dir("resolve-yaml");
        std::fs::write(
            dir.join("resolve.yaml"),
            format!("id: resolver-agent\ntmux_session: {name}\npreferred_platform: chela\n"),
        )
        .expect("write yaml");
        assert_eq!(
            resolve_session("resolver-agent", Some(&dir)),
            Some(name.clone()),
            "YAML id must resolve to its live session"
        );

        // Dead sessions never resolve, via both paths.
        let dead = unique_session("dead");
        assert_eq!(resolve_session(&dead, None), None);
        let dir2 = temp_dir("dead-yaml");
        std::fs::write(
            dir2.join("dead.yaml"),
            format!("id: dead-agent\ntmux_session: {dead}\n"),
        )
        .expect("write yaml");
        assert_eq!(
            resolve_session("dead-agent", Some(&dir2)),
            None,
            "YAML id with a dead session must not resolve"
        );

        // has-session negative (S7's underlying probe).
        assert!(!tmux_has_session(&dead));

        kill_session(&name);
    }

    #[test]
    fn list_agents_enriches_a_live_session_from_yaml() {
        let _lock = crate::test_env_lock();
        let Some(_tmux) = crate::PrivateTmux::start() else {
            eprintln!("SKIP: tmux not installed — enrichment test");
            return;
        };
        let name = unique_session("enrich");
        create_session(&name);

        let dir = temp_dir("enrich-yaml");
        std::fs::write(
            dir.join("enrich.yaml"),
            format!(
                "id: enrich-agent\nname: Enrich Agent\nrole: Tester\n\
                 tmux_session: {name}\npreferred_platform: claude\n"
            ),
        )
        .expect("write yaml");

        let agents = list_agents(Some(&dir));
        let me = agents
            .iter()
            .find(|a| a.session == name)
            .expect("live test session must be listed");
        assert_eq!(me.id, "enrich-agent");
        assert_eq!(me.name.as_deref(), Some("Enrich Agent"));
        assert_eq!(me.role.as_deref(), Some("Tester"));
        assert_eq!(me.command, "sleep");
        // classify_platform("sleep") = unknown → YAML preferred_platform used.
        assert_eq!(me.platform, "claude");
        // The blank `sleep` pane is deterministically idle — assert the flag
        // end-to-end through list_agents, not just tmux_is_idle in isolation.
        assert!(me.idle, "blank pane must read as idle in the roster");

        // Unenriched live session: id falls back to the session name.
        let plain = unique_session("plain");
        create_session(&plain);
        let agents = list_agents(Some(&dir));
        let me = agents
            .iter()
            .find(|a| a.session == plain)
            .expect("plain session listed");
        assert_eq!(me.id, plain);
        assert_eq!(me.name, None);
        assert_eq!(me.platform, "unknown");

        kill_session(&name);
        kill_session(&plain);
    }

    #[test]
    fn idle_detection_reads_the_pane_last_line() {
        let _lock = crate::test_env_lock();
        let Some(_tmux) = crate::PrivateTmux::start() else {
            eprintln!("SKIP: tmux not installed — idle test");
            return;
        };

        // Case 1 — blank pane: a `sleep` pane emits nothing; empty capture is
        // the "nothing running" signal and must read as idle.
        let blank = unique_session("idle-blank");
        create_session(&blank);
        assert!(tmux_is_idle(&blank), "blank pane must read as idle");
        kill_session(&blank);

        // Case 2 — a last line ending in a prompt terminator (`>`): keystrokes
        // typed into a non-shell pane are echoed verbatim, so a line ending
        // `>` (no Enter) is exactly a prompt-looking last visible line.
        let typed = unique_session("idle-typed");
        create_session(&typed);
        let ok = std::process::Command::new("tmux")
            .args(["send-keys", "-t", &typed, "chela >"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(ok, "failed to seed prompt-looking line");
        assert!(
            tmux_is_idle(&typed),
            "`>`-terminated line must read as idle"
        );
        kill_session(&typed);

        // Case 3 — a real shell pane: bash executes the printf, then redraws
        // its own `$` prompt on the same line, so the trimmed capture ends
        // with the prompt terminator `$` — the common live-agent shape.
        let shell = unique_session("idle-prompt");
        let ok = std::process::Command::new("tmux")
            .args([
                "new-session",
                "-d",
                "-s",
                &shell,
                "-x",
                "80",
                "-y",
                "24",
                "bash",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(ok, "failed to create bash test session");
        let sent = std::process::Command::new("tmux")
            .args(["send-keys", "-t", &shell, "printf 'shell> '", "Enter"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(sent, "failed to seed prompt line");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !tmux_is_idle(&shell) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(
            tmux_is_idle(&shell),
            "`$`-terminated prompt must read as idle"
        );
        kill_session(&shell);
    }

    #[test]
    fn self_session_is_none_outside_tmux_env() {
        let _lock = crate::test_env_lock();
        let saved = std::env::var_os("TMUX");
        std::env::remove_var("TMUX");
        assert_eq!(self_session(), None, "no TMUX env → no self session");
        if let Some(v) = saved {
            std::env::set_var("TMUX", v);
        }
    }

    /// chela#1178 T4: with the gate forced to Unsupported, every agent helper
    /// refuses explicitly and launches nothing; the positive control shows the
    /// seam counts a real launch when supported, so zero is not a dead counter.
    #[test]
    fn agent_tmux_helpers_refuse_before_any_launch_when_unsupported() {
        let launches = || TMUX_LAUNCHES.with(std::cell::Cell::get);
        let before = launches();
        // A drop guard, so a failed assertion cannot leak the forced state (chela#1216).
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                FORCE_UNSUPPORTED.with(|f| f.set(false));
            }
        }
        let _reset = Reset;
        FORCE_UNSUPPORTED.with(|f| f.set(true));
        let send = crate::run_agent_send(
            &serde_json::json!({"target": "peer", "message": "hi"}),
            4096,
            None,
        );
        assert!(
            send.is_err_and(|e| e == TMUX_REFUSED),
            "send refuses explicitly"
        );
        let list = crate::run_agent_list(&serde_json::json!({}), 4096, None);
        assert!(
            list.is_err_and(|e| e == TMUX_REFUSED),
            "list refuses explicitly"
        );
        let status = crate::run_agent_status(&serde_json::json!({"target": "peer"}), 4096, None);
        assert!(
            status.is_err_and(|e| e == TMUX_REFUSED),
            "status refuses explicitly, not resolved:false"
        );
        let injected = crate::inject_into_tmux("peer", "hi");
        assert!(
            injected.starts_with("refused:") && injected.contains(TMUX_REFUSED),
            "{injected}"
        );
        assert!(!injected.contains("unknown session") && !injected.contains("unavailable"));
        assert_eq!(
            tmux_deliver_named("peer", "hi", "u").unwrap_err(),
            TMUX_REFUSED
        );
        assert!(self_session().is_none() && pane_target("peer").is_none());
        assert!(tmux_list_sessions().is_none() && tmux_pane_command("peer").is_none());
        assert!(!tmux_is_idle("peer"));
        assert_eq!(launches(), before, "a refusal launched nothing");
        FORCE_UNSUPPORTED.with(|f| f.set(false));
        #[cfg(unix)]
        {
            let _ = tmux_command().expect("supported path hands out a command");
            assert_eq!(launches(), before + 1);
        }
    }

    /// Backstop only (the behavioral test above proves the runtime gate): no
    /// production source builds a tmux command outside the one seam.
    #[test]
    fn tmux_commands_are_built_only_by_the_seam() {
        for (name, src) in [
            ("agents.rs", include_str!("agents.rs")),
            ("lib.rs", include_str!("lib.rs")),
        ] {
            // agents.rs: production plus its one cfg(test) probe sit before `mod tests`;
            // lib.rs: test-only helpers (private tmux server) start at its first cfg(test) item.
            let cut = if name == "agents.rs" {
                "\n#[cfg(test)]\nmod tests {"
            } else {
                "\n#[cfg(test)]\n"
            };
            let prod = src.split(cut).next().unwrap_or(src);
            let hits = prod.matches("Command::new(\"tmux\")").count();
            let allowed = usize::from(name == "agents.rs") * 2; // the seam + cfg(test) probe
            assert_eq!(hits, allowed, "{name}: tmux built outside tmux_command");
        }
    }

    /// Backstop: each production wrapper of a gated `_if` seam passes the real
    /// support check, so none can be wired to a constant.
    #[test]
    fn gated_wrappers_pass_the_real_support_check() {
        for (name, src) in [
            ("bash.rs", include_str!("bash.rs")),
            ("monitor.rs", include_str!("monitor.rs")),
            ("subagent.rs", include_str!("subagent.rs")),
            ("sandbox.rs", include_str!("sandbox.rs")),
        ] {
            let prod = src
                .split("\n#[cfg(test)]\nmod tests {")
                .next()
                .unwrap_or(src);
            // bash.rs uses the `_suspended` variant (it creates the child suspended on
            // Windows, chela#1178 T4 PR-3); every other wrapper uses the unix-only check.
            assert!(
                prod.contains("process_tree_supervision_supported()")
                    || (name == "bash.rs"
                        && prod.contains("process_tree_supervision_supported_suspended()")),
                "{name}: no wrapper calls the support check"
            );
        }
    }
}
