//! `chela logs` — query the JSONL event logs under `~/.chela/logs/` (chela#280).
//!
//! Two views over the same files:
//! - **Session list** (default): one row per log file — agent, start time,
//!   turns, cost, duration, exit. Derived from the lifecycle events
//!   (`process_start`/`process_end`, `task_start`/`task_end`) when present,
//!   with graceful degradation to filename + `turn_end` scanning for
//!   pre-#280 logs (AC7).
//! - **Session detail** (`--session <id>`): the event timeline of one file.
//!
//! Files are streamed line by line — a large log never loads wholesale.

use std::io::{BufRead, BufReader};
use std::path::PathBuf;

use chela_transport::ExitCode;

/// Options accepted by the `logs` subcommand.
#[derive(Debug, Default, PartialEq)]
pub struct LogsOptions {
    /// `--agent <id>` — only sessions whose events carry this agent id.
    pub agent: Option<String>,
    /// `--today` — only sessions whose log filename timestamp is today.
    pub today: bool,
    /// `--session <id>` — show the event timeline of one session
    /// (matched against the filename stem).
    pub session: Option<String>,
    /// `--summary` — aggregate per-agent stats instead of a session table.
    pub summary: bool,
    /// `--json` — emit JSON instead of the human table.
    pub json: bool,
}

impl LogsOptions {
    /// Parse `logs`-subcommand arguments (argv after the literal `logs`).
    ///
    /// Mirrors the main CLI's reject-don't-ignore stance: an unknown flag
    /// is an error, not a silent default.
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let mut options = Self::default();
        let mut index = 0;
        while index < args.len() {
            let arg = args[index].as_str();
            match arg {
                "--agent" => {
                    index += 1;
                    options.agent =
                        Some(args.get(index).ok_or("--agent requires a value")?.clone());
                }
                "--today" => options.today = true,
                "--session" => {
                    index += 1;
                    options.session =
                        Some(args.get(index).ok_or("--session requires a value")?.clone());
                }
                "--summary" => options.summary = true,
                "--json" => options.json = true,
                other => return Err(format!("unknown logs flag: {other}")),
            }
            index += 1;
        }
        Ok(options)
    }
}

/// One session row — the aggregate view of one log file.
#[derive(Debug, Default, Clone)]
struct SessionRow {
    agent: String,
    start_ts: Option<String>,
    turns: u32,
    cost_usd: f64,
    duration_secs: Option<f64>,
    exit_code: Option<i32>,
    file_stem: String,
}

/// Aggregate per-agent stats for `--summary`.
#[derive(Debug, Default)]
struct AgentSummary {
    sessions: u32,
    turns: u32,
    cost_usd: f64,
}

/// Locate `~/.chela/logs/`, listing `events-*.jsonl` sorted newest-first.
fn log_files() -> Result<Vec<PathBuf>, ExitCode> {
    let home = chela_kernel::default_home().map_err(|e| {
        eprintln!("chela logs: cannot resolve home ({e})");
        ExitCode::Internal
    })?;
    let dir = home.join("logs");
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .map_err(|e| {
            eprintln!("chela logs: cannot read {} ({e})", dir.display());
            ExitCode::Internal
        })?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("events-") && n.ends_with(".jsonl"))
        })
        .collect();
    // Filename timestamps sort lexicographically → newest-first by reverse.
    files.sort();
    files.reverse();
    Ok(files)
}

/// Filename stem of a path, as an owned String (empty when not UTF-8).
fn stem(path: &std::path::Path) -> String {
    path.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_string()
}

/// Always returns `"unknown"` — agent identity cannot be reliably extracted
/// from the filename because both agent ID and session name may contain dashes
/// (e.g., `dev-thclaws`). The caller (`scan_file`) overrides with the
/// authoritative `agent` field from `process_start` events. For post-#280 logs,
/// `process_start` is always present.
fn filename_agent(_stem: &str) -> String {
    "unknown".to_string()
}

/// Extract the ISO timestamp from an `events-...-{YYYYMMDDTHHMMSS}-{pid}` stem.
fn filename_ts(stem: &str) -> Option<String> {
    let parts: Vec<&str> = stem.split('-').collect();
    let raw = parts.iter().rev().nth(1)?;
    // YYYYMMDDTHHMMSS → YYYY-MM-DDTHH:MM:SS (best-effort display only).
    if raw.len() == 15 && raw.as_bytes()[8] == b'T' {
        Some(format!(
            "{}-{}-{}T{}:{}:{}",
            &raw[0..4],
            &raw[4..6],
            &raw[6..8],
            &raw[9..11],
            &raw[11..13],
            &raw[13..15]
        ))
    } else {
        None
    }
}

/// Stream-parse one JSONL log into a `SessionRow`.
///
/// Corrupt lines are skipped, not fatal (AC7: pre-#280 logs must degrade
/// gracefully — a partially written trailing line is normal after a crash).
fn scan_file(path: &std::path::Path) -> SessionRow {
    let mut row = SessionRow {
        file_stem: stem(path),
        ..SessionRow::default()
    };
    row.agent = filename_agent(&row.file_stem);
    row.start_ts = filename_ts(&row.file_stem);

    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("chela logs: could not read {}: {e}", path.display());
            return row;
        }
    };
    let reader = BufReader::new(file);
    for line in reader.lines() {
        let Ok(line) = line else { break };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue; // corrupt line — skip
        };
        let event_type = value.get("type").and_then(|t| t.as_str()).unwrap_or("");
        match event_type {
            "process_start" => {
                if let Some(ts) = value.get("ts").and_then(|t| t.as_str()) {
                    row.start_ts.get_or_insert_with(|| ts.to_string());
                }
                if let Some(agent) = value.get("agent").and_then(|a| a.as_str()) {
                    row.agent = agent.to_string();
                }
            }
            "process_end" => {
                if let Some(exit) = value.get("exit_code").and_then(|c| c.as_i64()) {
                    row.exit_code = Some(exit as i32);
                }
                if let Some(cost) = value.get("total_cost_usd").and_then(|c| c.as_f64()) {
                    row.cost_usd = cost;
                }
                if let Some(d) = value.get("duration_secs").and_then(|c| c.as_f64()) {
                    row.duration_secs = Some(d);
                }
            }
            "task_start" => row.turns = row.turns.saturating_add(1),
            // Pre-#280 logs have no task events; fall back to counting
            // turn_end as a rough session-shape signal.
            "turn_end" => {
                if row.turns == 0 {
                    row.turns = row.turns.saturating_add(1);
                }
                if row.cost_usd == 0.0 {
                    if let Some(cost) = value.get("cost_usd").and_then(|c| c.as_f64()) {
                        row.cost_usd = cost;
                    }
                }
            }
            _ => {}
        }
    }
    row
}

/// `2m 21s`-style duration for the human table.
fn human_duration(secs: f64) -> String {
    let total = secs.round() as u64;
    if total < 60 {
        format!("{total}s")
    } else if total < 3600 {
        format!("{}m {:02}s", total / 60, total % 60)
    } else {
        format!("{}h {:02}m", total / 3600, (total % 3600) / 60)
    }
}

/// Today's date prefix (UTC) for `--today`, matching the filename timestamp
/// format `YYYYMMDD...`.
fn today_prefix() -> String {
    let now = chela_transport::unix_now();
    let secs = now;
    let days = secs / 86_400;
    let (y, m, d) = civil_from_days(days as i64);
    format!("{y:04}{m:02}{d:02}")
}

/// Days-since-epoch → (year, month, day). Hinnant's civil_from_days.
fn civil_from_days(z: i64) -> (i64, u64, u64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

/// Entry point for `chela logs`.
pub fn run(options: LogsOptions) -> ExitCode {
    let files = match log_files() {
        Ok(files) => files,
        Err(code) => return code,
    };

    // Session detail view: one file, full timeline.
    if let Some(ref wanted) = options.session {
        let found = files.iter().find(|p| {
            let s = stem(p);
            s == *wanted || s.contains(wanted.as_str())
        });
        let Some(path) = found else {
            eprintln!("chela logs: no session matching {wanted:?}");
            return ExitCode::TaskFailed;
        };
        return show_session(path, &options);
    }

    let mut rows: Vec<SessionRow> = files.iter().map(|p| scan_file(p)).collect();

    if options.today {
        let prefix = today_prefix();
        rows.retain(|row| row.file_stem.contains(&prefix));
    }
    if let Some(ref agent) = options.agent {
        rows.retain(|row| row.agent == *agent);
    }

    if options.summary {
        show_summary(&rows, &options);
    } else if options.json {
        show_json(&rows);
    } else {
        show_table(&rows);
    }
    ExitCode::Clean
}

/// Print the human session table.
fn show_table(rows: &[SessionRow]) {
    println!(
        "{:<12} {:<20} {:>5}  {:>8}  {:>9}  {:>4}",
        "AGENT", "TIME", "TURNS", "COST", "DURATION", "EXIT"
    );
    for row in rows {
        println!(
            "{:<12} {:<20} {:>5}  {:>8}  {:>9}  {:>4}",
            row.agent,
            row.start_ts.as_deref().unwrap_or("?"),
            row.turns,
            format!("${:.2}", row.cost_usd),
            row.duration_secs
                .map(human_duration)
                .unwrap_or_else(|| "?".to_string()),
            row.exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "?".to_string()),
        );
    }
}

/// Per-agent aggregate view.
fn show_summary(rows: &[SessionRow], options: &LogsOptions) {
    let mut agents: std::collections::BTreeMap<String, AgentSummary> =
        std::collections::BTreeMap::new();
    for row in rows {
        let entry = agents.entry(row.agent.clone()).or_default();
        entry.sessions += 1;
        entry.turns += row.turns;
        entry.cost_usd += row.cost_usd;
    }
    if options.json {
        let entries: Vec<serde_json::Value> = agents
            .iter()
            .map(|(agent, s)| {
                serde_json::json!({
                    "agent": agent,
                    "sessions": s.sessions,
                    "turns": s.turns,
                    "cost_usd": (s.cost_usd * 100.0).round() / 100.0,
                })
            })
            .collect();
        println!("{}", serde_json::to_string(&entries).unwrap_or_default());
        return;
    }
    println!(
        "{:<12} {:>9} {:>7} {:>10}",
        "AGENT", "SESSIONS", "TURNS", "COST"
    );
    for (agent, s) in &agents {
        println!(
            "{:<12} {:>9} {:>7} {:>10}",
            agent,
            s.sessions,
            s.turns,
            format!("${:.2}", s.cost_usd)
        );
    }
}

/// JSON session list.
fn show_json(rows: &[SessionRow]) {
    let entries: Vec<serde_json::Value> = rows
        .iter()
        .map(|row| {
            serde_json::json!({
                "agent": row.agent,
                "start_ts": row.start_ts,
                "turns": row.turns,
                "cost_usd": row.cost_usd,
                "duration_secs": row.duration_secs,
                "exit_code": row.exit_code,
                "file": row.file_stem,
            })
        })
        .collect();
    println!("{}", serde_json::to_string(&entries).unwrap_or_default());
}

/// `--session <id>`: stream the file, printing each event line.
fn show_session(path: &std::path::Path, options: &LogsOptions) -> ExitCode {
    let Ok(file) = std::fs::File::open(path) else {
        eprintln!("chela logs: cannot open {}", path.display());
        return ExitCode::Internal;
    };
    for line in BufReader::new(file).lines() {
        let Ok(line) = line else { break };
        if options.json {
            println!("{line}");
        } else if let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) {
            let ts = value.get("ts").and_then(|t| t.as_str()).unwrap_or("?");
            let agent = value.get("agent").and_then(|a| a.as_str()).unwrap_or("?");
            let kind = value.get("type").and_then(|t| t.as_str()).unwrap_or("?");
            let detail = summarize_event(&value);
            println!("{ts}  {agent:<10} {kind:<16} {detail}");
        }
    }
    ExitCode::Clean
}

/// One-line human digest of an event for the timeline view.
fn summarize_event(value: &serde_json::Value) -> String {
    let kind = value.get("type").and_then(|t| t.as_str()).unwrap_or("");
    match kind {
        "task_start" => {
            let n = value
                .get("task_number")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let has_prompt = value.get("prompt").is_some();
            format!(
                "task #{n}{}",
                if has_prompt { " (prompt logged)" } else { "" }
            )
        }
        "task_end" => {
            let n = value
                .get("task_number")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let cost = value
                .get("cost_usd")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            format!("task #{n} ${cost:.2}")
        }
        "turn_end" => {
            let stop = value
                .get("stop_reason")
                .and_then(|v| v.as_str())
                .unwrap_or("?");
            format!("stop: {stop}")
        }
        "process_start" => {
            let model = value.get("model").and_then(|v| v.as_str()).unwrap_or("?");
            format!("model={model}")
        }
        "process_end" => {
            let exit = value
                .get("exit_code")
                .and_then(|v| v.as_i64())
                .unwrap_or(-1);
            format!("exit={exit}")
        }
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> LogsOptions {
        LogsOptions::default()
    }

    #[test]
    fn logs_options_parse_flags() {
        let args: Vec<String> = ["--agent", "devops", "--today", "--json"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let parsed = LogsOptions::parse(&args).expect("valid flags");
        assert_eq!(parsed.agent.as_deref(), Some("devops"));
        assert!(parsed.today);
        assert!(parsed.json);
        assert!(!parsed.summary);
    }

    #[test]
    fn logs_options_reject_unknown_flag() {
        let args: Vec<String> = vec!["--bogus".to_string()];
        assert!(LogsOptions::parse(&args).is_err());
    }

    #[test]
    fn logs_options_require_values() {
        let args: Vec<String> = vec!["--agent".to_string()];
        assert!(LogsOptions::parse(&args).is_err());
        let args: Vec<String> = vec!["--session".to_string()];
        assert!(LogsOptions::parse(&args).is_err());
    }

    #[test]
    fn logs_options_defaults() {
        let parsed = LogsOptions::parse(&[]).expect("empty is valid");
        assert_eq!(parsed, opts());
    }

    #[test]
    fn filename_agent_returns_unknown_for_ambiguous_dashed_names() {
        // Post-#280 filenames have agent + session between "events-" and
        // "-{ts}-{pid}", but both may contain dashes. filename_agent cannot
        // reliably split them, so it returns "unknown" and defers to the
        // process_start event's agent field (scan_file handles this).
        assert_eq!(
            filename_agent("events-devops-chela-20260814T101730-12345"),
            "unknown"
        );
        // Dashed agent name (e.g., dev-thclaws) — must NOT mis-parse as "dev".
        assert_eq!(
            filename_agent("events-dev-thclaws-bench-20260814T101730-12345"),
            "unknown"
        );
    }

    #[test]
    fn filename_agent_marks_pre280_layout_unknown() {
        // Pre-#280: events-{session}-{ts}-{pid} — only 4 dash parts.
        assert_eq!(
            filename_agent("events-chela-20260814T101730-12345"),
            "unknown"
        );
    }

    #[test]
    fn filename_ts_formats_iso() {
        assert_eq!(
            filename_ts("events-devops-chela-20260814T101730-12345").as_deref(),
            Some("2026-08-14T10:17:30")
        );
    }

    #[test]
    fn human_duration_formats() {
        assert_eq!(human_duration(45.0), "45s");
        assert_eq!(human_duration(141.0), "2m 21s");
        assert_eq!(human_duration(853.0), "14m 13s");
        assert_eq!(human_duration(7800.0), "2h 10m");
    }

    #[test]
    fn civil_from_days_matches_known_date() {
        // 2026-08-14 is day 20679 since epoch.
        assert_eq!(civil_from_days(20_679), (2026, 8, 14));
    }

    #[test]
    fn scan_file_parses_lifecycle_events() {
        let dir = std::env::temp_dir().join(format!("chela-logs-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("events-testagent-chela-20260814T101730-99999.jsonl");
        let lines = [
            r#"{"ts":"2026-08-14T10:17:30.100Z","agent":"testagent","type":"process_start","model":"m","cwd":"/tmp","version":"1.7.0","interactive":false,"skill_count":0,"mcp_server_count":0}"#,
            r#"{"ts":"2026-08-14T10:17:30.200Z","agent":"testagent","type":"task_start","task_number":1}"#,
            r#"{"ts":"2026-08-14T10:17:30.300Z","agent":"testagent","type":"turn_end","stop_reason":"done","context_exhausted":false}"#,
            r#"{"ts":"2026-08-14T10:17:31.000Z","agent":"testagent","type":"task_end","task_number":1,"turns":1,"cost_usd":0.48,"duration_secs":0.8,"exit_reason":"done"}"#,
            r#"{"ts":"2026-08-14T10:17:31.100Z","agent":"testagent","type":"process_end","tasks_completed":1,"total_cost_usd":0.48,"duration_secs":1.0,"exit_code":0}"#,
            "this line is corrupt json",
        ];
        let body = lines.join("\n") + "\n";
        std::fs::write(&path, body).expect("write");

        let row = scan_file(&path);
        assert_eq!(row.agent, "testagent");
        assert_eq!(row.turns, 1);
        assert!((row.cost_usd - 0.48).abs() < 1e-9);
        assert_eq!(row.exit_code, Some(0));
        assert!(row.duration_secs.is_some_and(|d| (d - 1.0).abs() < 1e-9));

        std::fs::remove_file(&path).ok();
        std::fs::remove_dir(&dir).ok();
    }

    #[test]
    fn scan_file_degrades_for_pre280_logs() {
        let dir = std::env::temp_dir().join(format!("chela-logs-pre280-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        // Pre-#280 layout: no agent, no lifecycle events, bare turn_end.
        let path = dir.join("events-chela-20260813T090000-4242.jsonl");
        let body = concat!(
            r#"{"type":"turn_start","turn":1}"#,
            "\n",
            r#"{"type":"turn_end","stop_reason":"done","cost_usd":1.25,"context_exhausted":false}"#,
            "\n",
        );
        std::fs::write(&path, body).expect("write");

        let row = scan_file(&path);
        assert_eq!(row.agent, "unknown");
        assert_eq!(row.turns, 1);
        assert!((row.cost_usd - 1.25).abs() < 1e-9);
        assert_eq!(row.exit_code, None);

        std::fs::remove_file(&path).ok();
        std::fs::remove_dir(&dir).ok();
    }
}
