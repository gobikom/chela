//! The work panel's Tasks and MCP tabs (#469), read-only: a key starts `chela tasks list` or
//! `chela mcp list` on a thread, bounded in time and size. Its output is untrusted text.
//! #470: a confirmed key runs one of six fixed commands on the id of a row the same way. It
//! runs as the person, outside the session's sandbox: only a checked id joins the fixed words.
//! #527: approve also takes the checked names of the request that `chela tasks show` gave for it.

use std::collections::HashMap;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{Builder, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::events::{ascii, cut, row_of, str_of};
use crate::signals;
use crate::thai_words::field_display;

/// The whole command line of each read: no text of the person or of chela is ever in it.
const ARGV: [&str; 2] = ["tasks list --json --limit 500", "mcp list --json"];
/// The most rows kept of one answer, the most bytes read of it, and how long it may take.
pub const MAX_ROWS: usize = 500;
const LIMITS: (usize, Duration) = (1024 * 1024, Duration::from_secs(5));
const POLL: Duration = Duration::from_millis(5);
pub const ERR: u64 = 4096; // #527: the most bytes kept of chela's error output; the rest is dropped
/// #470: the actions, each the whole argv with `|` between its words and `#` for the id, and
/// their keys in that order: three of the Tasks tab, three of the MCP tab. One may take `ACT_FOR.0`;
/// `mcp test` `ACT_FOR.1`, more than the 31 s chela gives a server, so chela ends and reaps it first.
pub const ACTIONS: [&str; 6] = [
    "tasks|approve|#",
    "tasks|deny|#|--reason|denied from the terminal UI",
    "tasks|cancel|#|--reason|cancelled from the terminal UI",
    "mcp|enable|#|--json",
    "mcp|disable|#|--json",
    "mcp|test|#|--json",
];
pub const KEYS: &str = "adcext";
pub const ACT_FOR: (Duration, Duration) = (Duration::from_secs(30), Duration::from_secs(45));

/// #470: whether `id` may be an argument: `[A-Za-z0-9._-]{1,64}`, the first no mark (so no flag).
pub fn is_safe_id(id: &str) -> bool {
    let rest = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
    id.len() <= 64 && id.bytes().all(rest) && id.starts_with(|c: char| c.is_ascii_alphanumeric())
}

/// #470: the argv of action `at` on `id`: its fixed words, and the id only if it `is_safe_id`.
pub fn argv(at: usize, id: &str) -> Option<Vec<&str>> {
    let words = ACTIONS.get(at).filter(|_| is_safe_id(id))?.split('|');
    let word = |word| [word, id][usize::from(word == "#")];
    Some(words.map(word).collect())
}

/// The rows of a tab, each the cells of one task or server (id or name first), or why none.
pub type Answer = Result<Vec<Vec<String>>, String>;
pub type Ran = Result<String, String>;
/// #527: the gate request a blocked task waits on: the rows that show it, cleaned, and what
/// names it to `approve` (`Pin`); or the one row that says why approve is not asked.
pub type Request = Result<(Vec<String>, Pin), String>;
/// The dispatch id, the digest of an irreversible request, and the gate point (#606).
pub type Pin = (String, Option<String>, String);
/// #606: the gate points `chela tasks approve --expect-point` takes.
const POINTS: [&str; 3] = ["dispatch", "accept", "irreversible"];
const UNREAD: &str = "could not read the request";
const FREE: &str = "not blocked on a gate request";
const AGAIN: &str = "; press a to read the request again";

/// #527: whether `s` is `n` lowercase hex digits, as chela prints a dispatch id (32) and a digest (64).
fn is_hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// #527: the words that name a request to `approve`, each value checked again: none if one fails.
/// #606: they pin its gate point too. A digest does that for an irreversible request (`chela`
/// refuses `--expect-sha` at any other point, and the longer line would not fit 80 columns);
/// the other two points are named with `--expect-point`.
fn pin((id, sha, point): &Pin) -> Option<Vec<&str>> {
    let sha = sha.as_deref();
    let ok = is_hex(id, 32)
        && sha.is_none_or(|sha| is_hex(sha, 64))
        && POINTS.contains(&point.as_str())
        && sha.is_some() == (point == "irreversible");
    let last = sha.map_or(["--expect-point", point], |sha| ["--expect-sha", sha]);
    ok.then(|| ["--expect-request", id].into_iter().chain(last).collect())
}

/// #527: the request of task `id` in what `chela tasks show <id> --json` printed. Untrusted: a
/// text is drawn only cleaned, and any shape but the one chela prints is not read (`UNREAD`).
pub fn request(id: &str, json: &str) -> Request {
    let v: Value = serde_json::from_str(json).unwrap_or_default();
    let (g, task) = (&v["gate_request"], v["task"]["id"].as_u64());
    let here = task.is_some_and(|n| Ok(n) == id.parse());
    let bad = || [UNREAD, FREE][usize::from(here && g.is_null())].to_string();
    let raw = |key: &str| g[key].as_str().ok_or_else(bad);
    let text = |key: &str| raw(key).map(field_display);
    // A key that is there as `null` says none was given; a key that is not there is not read.
    // #547: a blank one is as none.
    let said = |key: &str| match g.get(key) {
        Some(Value::Null) => Ok("no reason given".to_string()),
        _ => match raw(key)?.trim().is_empty() {
            true => Ok("no reason given".to_string()),
            false => text(key),
        },
    };
    let point = raw("point").ok().filter(|point| POINTS.contains(point));
    if point.is_none() && here && g.is_object() {
        let points = "dispatch, accept or irreversible";
        return Err(format!("{UNREAD}: its gate point is not {points}"));
    }
    let point = point.ok_or_else(bad)?;
    let (of, why) = (raw("dispatch_id")?, said("reason")?);
    let by = [text("by"), Ok("no gate".into())][usize::from(g["by"].is_null())].clone()?;
    let known = here && is_hex(of, 32);
    let repeat = g["repeat"].as_bool().filter(|_| known).ok_or_else(bad)?;
    let first = format!("approve #{id}? {point} request, asked by {by}: {why}");
    let first = first.split_whitespace().collect::<Vec<_>>().join(" "); // no padding of theirs
    let (mut rows, mut sha) = (vec![first], None);
    if point == "irreversible" {
        // The action is a name: no blank of it is drawn (a leading one would read as a continuation),
        // and no `:` (it would end the name early) nor a leading `+` (ASCII mark of a next row).
        let action = text("action")?
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let action = action.replacen(':', &named(':', 1), usize::MAX);
        let action = match action.strip_prefix('+').filter(|_| ascii()) {
            Some(rest) => named('+', 1) + rest,
            None => action,
        };
        // #547: row 1 of a request is its command, as it runs: no run of blanks goes unnamed.
        rows.push(format!("  {action}: {}", blanks(&text("command")?)));
        if !g["approvable"].as_bool().ok_or_else(bad)? {
            return Err(format!(
                "not approvable: {}",
                refusal(&said("unapprovable_reason")?)
            ));
        }
        sha = Some(raw("command_sha256")?.to_string()).filter(|sha| is_hex(sha, 64));
        sha.as_ref().ok_or_else(bad)?;
    }
    let repeats = "repeat request: approve it from a shell with --repeat";
    let pin = (of.to_string(), sha, point.to_string());
    [Ok((rows, pin)), Err(repeats.into())][usize::from(repeat)].clone()
}

/// #547: `n` of char `c` named as an escaped char is (`⟨U+0020×9⟩`; ASCII `<U+0020 x9>`).
fn named(c: char, n: usize) -> String {
    let [open, times, close] = [["⟨", "×", "⟩"], ["<", " x", ">"]][usize::from(ascii())];
    let times = [String::new(), format!("{times}{n}")][usize::from(n > 1)].clone();
    format!("{open}U+{:04X}{times}{close}", c as u32)
}

/// #547: a command as drawn, each run of blanks that is two or more, or is first or last, named as
/// an escaped char is (`named`): padding cannot push a text of the command out of sight or
/// onto a row alone, and no blank of it is dropped or merged. Only a lone inner blank is drawn
/// (`panel::hang` names it where a row breaks on it).
fn blanks(command: &str) -> String {
    let (mut out, mut n) = (String::with_capacity(command.len()), 0);
    for (at, c) in command.chars().map(Some).chain([None]).enumerate() {
        if c == Some(' ') {
            n += 1;
            continue;
        }
        let edge = at == n || c.is_none(); // the run began the command, or ends it
        match n {
            0 => {}
            1 if !edge => out.push(' '),
            _ => out.push_str(&named(' ', n)),
        }
        n = 0;
        out.extend(c);
    }
    out
}

/// #547: the reason a request is not approvable, as one row: its blanks as one, and not at all if it
/// quotes the footer's `y runs` (no question is open then, and `y` runs nothing).
fn refusal(reason: &str) -> String {
    let one = reason.split_whitespace().collect::<Vec<_>>().join(" ");
    let quotes = one.to_lowercase().contains("y runs");
    [one, "the reason cannot be shown here".into()][usize::from(quotes)].clone()
}

/// #527: why a chela failed: `: ` and the first line with text in `out` (what it printed, a line
/// break, its error output), cleaned and masked, 200 characters at most, each drawn or named; or nothing.
pub fn reason(out: &[u8]) -> String {
    let text = str_of(&serde_json::json!({ "": String::from_utf8_lossy(out) }), "");
    let line = text.lines().find(|l| !l.trim().is_empty());
    field_display(&line.map_or(String::new(), |l| format!(": {:.200}", l.trim())))
}

/// Runs `cmd` and returns what it printed, or why it failed (`reason`): no shell, no input, and its
/// error output read here. It is killed at a limit (`max`: bytes, time), or when `stop` is set or the
/// UI got a signal: `None` then (#527), as what it did is not known.
pub fn run(mut cmd: Command, max: (usize, Duration), stop: &AtomicBool) -> Option<Ran> {
    cmd.stdin(Stdio::null()).stderr(Stdio::piped());
    let whole = Path::new(cmd.get_program()).is_absolute(); // else nothing is searched for
    let spawned = whole.then(|| cmd.stdout(Stdio::piped()).spawn().ok());
    let Some(mut child) = spawned.flatten() else {
        return Some(Err(NONE.into()));
    };
    let _counted = signals::PanelChild::with_pid(child.id()); // #619: until it is reaped, below
    let pipe = child.stdout.take().expect("piped");
    let mut out = pipe.take(max.0 as u64 + 1);
    let (tx, rx) = mpsc::channel();
    let _ = Builder::new().spawn(move || {
        let mut bytes = Vec::new();
        let _ = out.read_to_end(&mut bytes);
        let _ = tx.send(bytes);
    });
    let (mut err, (etx, erx)) = (child.stderr.take().expect("piped"), mpsc::channel());
    let _ = Builder::new().spawn(move || {
        let mut bytes = Vec::new();
        let _ = err.by_ref().take(ERR).read_to_end(&mut bytes);
        let cut = bytes.len() as u64 == ERR; // #561: its last line may be cut, a key in it short
        while cut && bytes.pop().is_some_and(|b| b != b'\n' && b != b'\r') {} // of a run: drop it
        let _ = etx.send(bytes);
        let _ = std::io::copy(&mut err, &mut std::io::sink()); // so chela never waits or fails on it
    });
    let err = || erx.recv_timeout(POLL * 200).unwrap_or_default(); // 1 s: a helper may hold it open
    let end = Instant::now() + max.1;
    let stopped = || stop.load(Ordering::Relaxed) || signals::pending().is_some(); // #619
    let waiting = || Instant::now() < end && !stopped();
    let bytes = loop {
        match rx.recv_timeout(POLL) {
            Err(mpsc::RecvTimeoutError::Timeout) if waiting() => {}
            got => break got.ok(),
        }
    };
    let small = bytes.as_ref().is_some_and(|b| b.len() <= max.0);
    let mut status = None;
    while small && status.is_none() && waiting() {
        status = child.try_wait().ok().flatten();
        std::thread::sleep(POLL * u32::from(status.is_none()));
    }
    let _ = (child.kill(), child.wait());
    Some(match (bytes, status) {
        (Some(_), _) if !small => Err("too much output".into()),
        (_, None) if stopped() => return None,
        (Some(bytes), Some(s)) if s.success() => Ok(String::from_utf8_lossy(&bytes).into_owned()),
        (Some(out), Some(s)) => Err(format!("chela {s}{}", reason(&[out, err()].join(&b'\n')))),
        _ => Err("timed out".into()),
    })
}

/// The rows of an answer (`at`: 0 tasks, 1 servers), at most `MAX_ROWS`; anything but the
/// list chela prints is an error. Each text is one sanitized, scrubbed and cut line.
pub fn parse(at: usize, json: &str) -> Answer {
    let bad = || "chela printed no list".to_string();
    let v: Value = serde_json::from_str(json).map_err(|_| bad())?;
    let list = [&v, &v["servers"]][at].as_array().ok_or_else(bad)?;
    let item = |e: &Value| {
        let cell = |key: &str| cut(row_of(e, key));
        let need = |key: &str| (!e[key].is_null()).then(|| cell(key));
        let word = |key: &str, off: &str| Some([off, key][usize::from(e[key].as_bool()?)].into());
        // #470: the last cell, never drawn, is the id an action passes: the text chela printed,
        // if the cell on screen shows it whole and unchanged and it `is_safe_id`; else empty.
        let raw = |key: &str| e[key].as_str().map_or(e[key].to_string(), Into::into);
        let pass = |key, cell: &str| cell.repeat((raw(key) == cell && is_safe_id(cell)).into());
        if at == 1 {
            let name = need("name").unwrap_or("(invalid name)".into());
            let (on, valid) = (word("enabled", "disabled")?, word("valid", "invalid")?);
            let id = pass("name", &name);
            return Some(vec![name, need("transport")?, on, valid, id]);
        }
        let tries = format!("try {}/{}", need("attempt")?, need("max_attempts")?);
        let (id, batch) = (format!("#{}", need("id")?), need("batch_id"));
        let batch = batch.unwrap_or("no batch".into());
        let (key, why, pass) = (cell("dedupe_key"), cell("reason"), pass("id", &id[1..]));
        // #527: before it the whole reason, not drawn either: a block that changed past the cut is seen.
        let (state, all) = (need("status")?, raw("reason"));
        Some(vec![id, state, tries, batch, key, why, all, pass])
    };
    let rows = list.iter().take(MAX_ROWS);
    let rows = rows.map(|e| item(e).ok_or_else(bad)).collect::<Answer>()?;
    // The tasks of a batch are together, the batches in the order chela gave them: newest first.
    // #521: a batch is its whole id, not the 64 characters that are drawn: two that share them stay two.
    let batch = |e: &Value| (!e["batch_id"].is_null()).then(|| e["batch_id"].to_string());
    let keys: Vec<_> = list.iter().take(MAX_ROWS).map(batch).collect();
    let first = |i: usize| keys.iter().position(|key| *key == keys[i]).unwrap_or(i);
    let mut rows: Vec<_> = rows.into_iter().enumerate().collect();
    if at == 0 {
        mark_alike(&mut rows, &keys);
    }
    rows.sort_by_key(|(i, _)| first(*i) * usize::from(at == 0));
    let rows = rows.into_iter().map(|(_, row)| row).collect();
    Ok(rows)
}

/// #619: batches that are not the same (`keys`, by the row's place in chela's list) and draw
/// the same cell get a mark in front, `[1] `, `[2] ` in chela's order, within the cell's 64.
fn mark_alike(rows: &mut [(usize, Vec<String>)], keys: &[Option<String>]) {
    let mut alike: HashMap<String, Vec<&str>> = HashMap::new();
    for (i, row) in rows.iter() {
        if let Some(key) = &keys[*i] {
            let same = alike.entry(row[3].clone()).or_default();
            if !same.contains(&key.as_str()) {
                same.push(key);
            }
        }
    }
    for (i, row) in rows.iter_mut() {
        let same = alike.get(&row[3]).filter(|same| same.len() > 1);
        let mark = same.zip(keys[*i].as_deref());
        if let Some(n) = mark.and_then(|(same, key)| same.iter().position(|k| *k == key)) {
            row[3] = cut(format!("[{}] {}", n + 1, row[3]));
        }
    }
}

/// Why no chela runs: none was found, it is under the work folder, it has other links, or it is not
/// where it was at start-up. Each is what a read or an action says in place of a result.
pub const NONE: &str = "could not start chela";
const UNDER: &str = "chela is under the work folder, so it is not run";
const LINKED: &str = "chela has other links to it, so it is not run";
const MOVED: &str = "chela is not where it was at start-up, so it is not run";

/// The file name to look for: on Windows a name with no extension is `name.exe`. `None`: the name
/// ends in a separator (a folder, as it is written), checked before any `.exe` is added.
fn file_name(name: &str, windows: bool) -> Option<String> {
    let sep = ['/', ['/', '\\'][usize::from(windows)]];
    let bare = windows && !name.is_empty() && Path::new(name).extension().is_none();
    let file = [name.to_string(), format!("{name}.exe")][usize::from(bare)].clone();
    (!name.ends_with(sep)).then_some(file)
}

/// The chela of every read, resolved once at start-up as the session's chela is found: a
/// path as it is, a bare `name` in the folders of `path`, seen from the start folder `at[0]`.
/// Canonical, and never under the work folder `at[1]`, where the session can write, nor a file with
/// another link (one could be a file in it): `Err` says which.
pub fn locate(
    name: &str,
    path: Option<std::ffi::OsString>,
    at: [&Path; 2],
) -> Result<PathBuf, &'static str> {
    // A name with a separator is a path, a trailing one too (`chela/` is no bare name).
    let sep = ['/', std::path::MAIN_SEPARATOR];
    let dirs = match name.contains(sep) {
        true => vec![PathBuf::new()],
        false => std::env::split_paths(&path.ok_or(NONE)?).collect(),
    };
    let name = file_name(name, cfg!(windows)).ok_or(NONE)?;
    let files = dirs.iter().map(|d| at[0].join(d).join(&name));
    let files = files.filter_map(|f| f.canonicalize().ok().filter(|f| f.is_file()));
    #[cfg(unix)]
    let files = files.filter(|f| f.metadata().is_ok_and(|m| m.mode() & 0o111 != 0));
    let work = at[0].join(at[1]).canonicalize().map_err(|_| NONE)?;
    let file = files.take(1).last().ok_or(NONE)?;
    #[cfg(unix)]
    if file.metadata().is_ok_and(|m| m.nlink() > 1) {
        return Err(LINKED);
    }
    (!file.starts_with(work)).then_some(file).ok_or(UNDER)
}

/// `locate`, with no word on why not.
#[cfg(test)]
pub fn found(name: &str, path: Option<std::ffi::OsString>, at: [&Path; 2]) -> Option<PathBuf> {
    locate(name, path, at).ok()
}

/// What a child of a read or an action may inherit of the UI's environment: where chela keeps its
/// store and its home, the language and the time zone, and what a program needs to start. Every other
/// name (a key, a token, a proxy with a password) is left out.
const ENV: [&str; 39] = [
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "LC_ADDRESS",
    "LC_COLLATE",
    "LC_CTYPE",
    "LC_IDENTIFICATION",
    "LC_MEASUREMENT",
    "LC_MESSAGES",
    "LC_MONETARY",
    "LC_NAME",
    "LC_NUMERIC",
    "LC_PAPER",
    "LC_TELEPHONE",
    "LC_TIME",
    "TZ",
    "TMPDIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "CHELA_HOME",
    "CHELA_STORE_DIR",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "TEMP",
    "TMP",
    "USERNAME",
    "HOMEDRIVE",
];

/// The variables of `vars` a child may have: the names of `ENV` (on Windows, in any case), the
/// locale ones by name, so no other `LC_` name (`LC_GITHUB_TOKEN`) passes.
pub fn child_env(
    vars: impl Iterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    let ok = |name: &std::ffi::OsStr| {
        let name = name
            .to_str()
            .map(|n| [n.to_string(), n.to_ascii_uppercase()][usize::from(cfg!(windows))].clone());
        name.is_some_and(|n| ENV.contains(&n.as_str()))
    };
    vars.filter(|(name, _)| ok(name)).collect()
}

/// One tab: the read in flight, and the last answer with the time it came.
#[derive(Default)]
pub struct Tab {
    pub reading: Option<JoinHandle<Option<Answer>>>,
    pub got: Option<(Instant, Answer)>,
    /// #521: when and what the last good read gave, while the latest read failed (and it gave rows):
    /// shown, with its age, never acted on.
    pub kept: Option<(Instant, Vec<Vec<String>>)>,
    /// How many answers came: what is drawn from `got` is made again when it moves.
    pub reads: u64,
}

/// The reads of both tabs: at most one in flight for a tab, so the UI thread never waits;
/// dropping it stops them. `bin` (from `found`; run only if absolute) runs in `dir` (`None`: here).
#[derive(Default)]
pub struct Reads {
    pub tabs: [Tab; 2],
    pub bin: PathBuf,
    pub dir: Option<PathBuf>,
    /// #545: why no chela was resolved (empty: one was, or none is asked for): the text of every
    /// run, in place of a result.
    pub why: &'static str,
    /// #470: the one action in flight: its command line as it is shown, its tab, its thread.
    pub acting: Option<(String, usize, JoinHandle<Option<Ran>>)>,
    pub act_for: (Duration, Duration), // `ACT_FOR`, from `work_reads`
    /// #561: a row for each new failure of a read: the one above the list cuts a long reason.
    pub failed: Vec<String>,
    /// #527: the request read for approve: the id it is of, when it was asked for or came, and it.
    pub asked: Option<(String, Instant, Option<Request>)>,
    pub asking: Option<JoinHandle<Request>>,
    stop: Arc<AtomicBool>,
}

impl Reads {
    /// #545: the reads of a start: the work folder `cwd` (as given, or here) resolved once to the
    /// folder itself, so a symlink repointed later changes nothing, and the chela `locate` finds for it.
    pub fn at_start(&mut self, name: &str, path: Option<std::ffi::OsString>, cwd: Option<PathBuf>) {
        let canon = |d: &Path| Path::new(".").join(d).canonicalize().ok();
        self.dir = cwd.map(|d| canon(&d).unwrap_or(d));
        let at = [".".as_ref(), self.dir.as_deref().unwrap_or("".as_ref())];
        (self.bin, self.why) = match locate(name, path, at) {
            Ok(bin) => (bin, ""),
            Err(why) => (PathBuf::new(), why),
        };
    }

    /// #545: why nothing is run now, if so: no chela was resolved, the file is no longer the one
    /// found at start-up (the folder holding it is a link now: as it was checked then not to be under
    /// the work folder, it is not now either), or it has other links now. Checked as each command is
    /// made; a change between this check and the start of the run is not seen.
    fn blocked(&self) -> Option<&'static str> {
        let now = self
            .bin
            .canonicalize()
            .ok()
            .filter(|_| self.bin.is_absolute());
        #[cfg(unix)]
        let linked = now.is_some() && self.bin.metadata().is_ok_and(|m| m.nlink() > 1);
        #[cfg(not(unix))]
        let linked = false;
        Some(self.why)
            .filter(|why| !why.is_empty())
            .or(now.is_some_and(|now| now != self.bin).then_some(MOVED))
            .or(linked.then_some(LINKED))
    }

    /// Starts the read of the panel's `tab` if it is Tasks or MCP with none in flight.
    pub fn start(&mut self, tab: usize) {
        self.start_on(tab, cfg!(unix));
    }

    /// `start` on a system that is `unix` or not. #521: off unix `chela mcp` is refused, so the MCP
    /// tab starts no read: it says that it is not available (`panel::heading`), not an error.
    fn start_on(&mut self, tab: usize, unix: bool) {
        let at = tab.wrapping_sub(crate::panel::TASKS);
        if self.tabs.get(at).is_none_or(|tab| tab.reading.is_some()) || !(unix || at == 0) {
            return;
        }
        let job = self.job(ARGV[at].split(' '), LIMITS);
        let read = move || Some(job()?.and_then(|json| parse(at, &json)));
        self.tabs[at].reading = Builder::new().spawn(read).ok();
    }

    /// The chela of the start with `args`, in the work folder: what every read and action runs.
    /// #545: with `child_env` only, never the whole environment of the UI. `mcp test` runs in `/`
    /// (on unix only root writes it; off unix that tab is never read): it starts the server from its
    /// own folder, and a relative name in the work folder is a file the session can write. An entry's
    /// own `cwd` still wins. chela reads no config from the folder it runs in.
    fn chela<'a>(&self, args: impl Iterator<Item = &'a str>) -> Command {
        let (mut cmd, dir) = (Command::new(&self.bin), self.dir.clone());
        let test = cmd.args(args).get_args().take(2).eq(["mcp", "test"]);
        let dir = dir.filter(|_| !test);
        cmd.current_dir(dir.unwrap_or([".", "/"][usize::from(test)].into()));
        cmd.env_clear().envs(child_env(std::env::vars_os()));
        cmd
    }

    /// #545: the run of `chela(args)` within `max`, to be done on a thread: it says why not
    /// (`blocked`, checked now, as the command is made) in place of a result.
    fn job<'a>(
        &self,
        args: impl Iterator<Item = &'a str>,
        max: (usize, Duration),
    ) -> impl FnOnce() -> Option<Ran> + Send + 'static {
        let (cmd, stop, no) = (self.chela(args), self.stop.clone(), self.blocked());
        move || no.map_or_else(|| run(cmd, max, &stop), |why| Some(Err(why.into())))
    }

    /// #527: starts the read of the request task `id` waits on, as a read is started, and forgets
    /// the one before; `None`: one is in flight or the id is refused, and nothing was started.
    pub fn ask(&mut self, id: &str) -> Option<()> {
        let args = Some(["tasks", "show", id, "--json"]);
        let args = args.filter(|_| is_safe_id(id) && self.asking.is_none())?;
        let (job, of, no) = (
            self.job(args.into_iter(), LIMITS),
            id.to_string(),
            self.blocked(),
        );
        // #545: a refused chela says why here too; a run that failed is a request not read.
        let read = move || match no {
            Some(why) => Err(why.into()),
            None => request(&of, &job().and_then(Result::ok).unwrap_or_default()),
        };
        self.asking = Some(Builder::new().spawn(read).ok()?);
        self.asked = Some((id.to_string(), Instant::now(), None));
        Some(())
    }

    /// #527: the argv of action `at` on `id`, as it is shown and as it is run. Approve's ends in the
    /// words that name the request read for that id: without that request there is no argv.
    pub fn words<'a>(&'a self, at: usize, id: &'a str) -> Option<Vec<&'a str>> {
        let mut argv = argv(at, id)?;
        if at == 0 {
            let asked = self.asked.as_ref().filter(|asked| asked.0 == id)?;
            let (_, named) = asked.2.as_ref()?.as_ref().ok()?;
            argv.extend(pin(named)?);
        }
        Some(argv)
    }

    /// #470: starts action `at` (of `ACTIONS`) on `id` through `run`, as a read is started,
    /// unless one is in flight or `argv` refuses the id; `None`: nothing was started.
    pub fn act(&mut self, at: usize, id: &str) -> Option<()> {
        let argv = self.words(at, id).filter(|_| self.acting.is_none())?;
        let wait = [self.act_for.0, self.act_for.1][at / 5];
        let thread = Builder::new()
            .spawn(self.job(argv.iter().copied(), (LIMITS.0, wait)))
            .ok()?;
        self.acting = Some((format!("chela {}", argv.join(" ")), at / 3, thread));
        Some(())
    }

    /// Takes the answer of each read that ended; one that broke off is an error too. #470: an
    /// action that ended, once no read of its tab is in flight, is returned as one row (the
    /// first line it printed, or why it failed) and its tab is read again.
    pub fn poll(&mut self) -> Option<String> {
        for (tab, what) in self.tabs.iter_mut().zip(["tasks", "MCP servers"]) {
            if tab.reading.as_ref().is_some_and(JoinHandle::is_finished) {
                let got = tab.reading.take().and_then(|thread| thread.join().ok());
                let got = got.unwrap_or(Some(Err("the read broke off".into())));
                let Some(got) = got else { continue }; // stopped: the UI ends
                let was = tab.got.as_ref().and_then(|got| got.1.as_ref().err());
                let new = got.as_ref().err().filter(|why| was != Some(*why));
                self.failed
                    .extend(new.map(|why| format!("could not read the {what}: {why}")));
                tab.kept = match (got.is_err(), tab.got.take()) {
                    (true, Some((at, Ok(rows)))) if !rows.is_empty() => Some((at, rows)),
                    (true, _) => tab.kept.take(),
                    _ => None,
                };
                tab.got = Some((Instant::now(), got));
                tab.reads += 1;
            }
        }
        if self.asking.as_ref().is_some_and(JoinHandle::is_finished) {
            let said = self.asking.take().and_then(|thread| thread.join().ok());
            let said = Some(said.unwrap_or(Err(UNREAD.into())));
            self.asked = self.asked.take().map(|a| (a.0, Instant::now(), said));
        }
        let free = |at: usize| self.tabs[at].reading.is_none();
        let ended =
            |act: &&(String, usize, JoinHandle<Option<Ran>>)| act.2.is_finished() && free(act.1);
        let at = self.acting.as_ref().filter(ended)?.1;
        let row = self.left();
        self.start(at + crate::panel::TASKS);
        row
    }

    /// #527: the row of the action in flight, given once: its end if it came (at exit also while
    /// its tab is read), else, or if it was stopped, that its result is unknown. One that still
    /// runs stays, with no name: the drop ends and reaps it.
    pub fn left(&mut self) -> Option<String> {
        let what = std::mem::take(&mut self.acting.as_mut()?.0);
        let ended = self.acting.take_if(|act| act.2.is_finished());
        let broke = |_| Some(Err("the action broke off".into()));
        let said = ended.and_then(|act| act.2.join().unwrap_or_else(broke));
        let line = |out| field_display(&cut(own_dash(&what, out)));
        // #527: a failed approve may mean another request by now, so its row says what to do next.
        let again = ["", AGAIN][usize::from(what.starts_with("chela tasks approve "))];
        let row = match said {
            None => format!("quit while running {what}: its result is unknown"),
            Some(Ok(out)) => format!("ran {what}: {}", line(out)),
            Some(Err(why)) => format!("ran {what}: failed, {why}{again}"),
        };
        (!what.is_empty()).then_some(row)
    }
}

/// The first line of `out`. #545: chela's own dash is a plain `-`, only when the line is exactly
/// what chela prints for the approve `what` that worked; any other dash is kept, and then named.
fn own_dash(what: &str, out: String) -> String {
    let line = row_of(&serde_json::json!({ "": out }), "");
    let plain = line.replacen('—', "-", 1);
    let words = what.strip_prefix("chela tasks approve ").unwrap_or("");
    let head = format!("approved task {} (", words.split(' ').next().unwrap_or(""));
    let rest = plain.strip_prefix(&head).and_then(|s| s.split_once(") - "));
    let (point, end) = rest.unwrap_or_default();
    let own = POINTS.contains(&point) && ["re-queued", "already re-queued"].contains(&end);
    [line, plain.clone()][usize::from(own)].clone()
}

impl Drop for Reads {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let reads = self.tabs.iter_mut().filter_map(|tab| tab.reading.take());
        reads.for_each(|thread| drop(thread.join()));
        drop(self.acting.take().map(|act| act.2.join()));
        drop(self.asking.take().map(JoinHandle::join));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::ffi::OsString;

    #[cfg(unix)]
    #[allow(dead_code)]
    mod exec_support {
        include!("../../../test-support/write_executable.rs");
    }

    /// What `chela tasks list --json` prints: three tasks, newest first, two of one batch.
    pub(crate) const TASKS: &str = r#"[
      {"id":6,"cwd":"/work","queue":"default","status":"failed","attempt":3,"max_attempts":3,
       "batch_id":"docs-pass","dedupe_key":"api-notes","lease_owner":null,"lease_expires_ms":null,
       "reason":"startup: no credential for the model","created_ms":3,"updated_ms":4,"terminal_ms":4},
      {"id":5,"cwd":"/work","queue":"default","status":"queued","attempt":0,"max_attempts":3,
       "batch_id":null,"dedupe_key":null,"lease_owner":null,"lease_expires_ms":null,
       "reason":null,"created_ms":2,"updated_ms":2,"terminal_ms":null},
      {"id":4,"cwd":"/work","queue":"default","status":"blocked","attempt":1,"max_attempts":3,
       "batch_id":"docs-pass","dedupe_key":"readme","lease_owner":null,"lease_expires_ms":null,
       "reason":"gate: needs approval","created_ms":1,"updated_ms":2,"terminal_ms":null}]"#;
    /// What `chela mcp list --json` prints: sorted by name; a bad name is `null`.
    pub(crate) const SERVERS: &str = r#"{"servers":[
      {"name":null,"valid":false,"transport":"stdio","target":null,"enabled":true,
       "auth_token":false,"env_keys":[],"invalid_env_keys":0,"timeout_secs":null},
      {"name":"docs","valid":true,"transport":"http","target":"https://docs.example",
       "enabled":false,"auth_token":true,"env_keys":[],"invalid_env_keys":0,"timeout_secs":30},
      {"name":"files","valid":true,"transport":"stdio","target":"files-server","enabled":true,
       "auth_token":false,"env_keys":["ROOT"],"invalid_env_keys":0,"timeout_secs":null}]}"#;

    fn rows(at: usize, json: &str) -> Vec<String> {
        let rows = parse(at, json).unwrap();
        rows.iter().map(|cells| cells.join("|")).collect()
    }

    /// V15: the rows of both lists as chela prints them. Fields the tab does not show are
    /// ignored; the tasks of a batch are together, newest first; a task with no batch and
    /// a server with no valid name say so.
    #[test]
    fn tasks_and_servers_are_read_from_the_lists_chela_prints() {
        assert_eq!(
            rows(0, TASKS),
            [
                "#6|failed|try 3/3|docs-pass|api-notes|startup: no credential for the model|startup: no credential for the model|6",
                "#4|blocked|try 1/3|docs-pass|readme|gate: needs approval|gate: needs approval|4",
                "#5|queued|try 0/3|no batch|||null|5",
            ]
        );
        assert_eq!(
            rows(1, SERVERS),
            [
                "(invalid name)|stdio|enabled|invalid|",
                "docs|http|disabled|valid|docs",
                "files|stdio|enabled|valid|files",
            ]
        );
        // The servers stay in the order chela printed them.
        let server = |name: &str| {
            format!(r#"{{"name":"{name}","valid":true,"transport":"stdio","enabled":true}}"#)
        };
        let text = format!(r#"{{"servers":[{},{}]}}"#, server("zeta"), server("alpha"));
        assert_eq!(
            rows(1, &text),
            [
                "zeta|stdio|enabled|valid|zeta",
                "alpha|stdio|enabled|valid|alpha"
            ]
        );
        assert!(parse(0, "[]").unwrap().is_empty());
        assert!(parse(1, r#"{"servers":[]}"#).unwrap().is_empty());
        // An id printed as a string is kept as it is.
        let text = r#"[{"id":"a.b-7","status":"done","attempt":1,"max_attempts":1,"new":[1]}]"#;
        assert_eq!(rows(0, text), ["#a.b-7|done|try 1/1|no batch|||null|a.b-7"]);
    }

    /// #521: the batches stay in the order chela gave them (newest first), not in the order of their
    /// names, and two batches that share the 64 characters that are drawn are two batches.
    #[test]
    fn batches_keep_chela_s_order_and_are_told_apart_by_the_whole_id() {
        let task = |id: u32, batch: &str| {
            format!(
                r#"{{"id":{id},"status":"queued","attempt":0,"max_attempts":1,"batch_id":"{batch}"}}"#
            )
        };
        let ids = |list: Vec<String>| {
            let rows = parse(0, &format!("[{}]", list.join(","))).unwrap();
            rows.iter().map(|row| row[0].clone()).collect::<Vec<_>>()
        };
        let got = ids(vec![task(9, "zz"), task(8, "aa"), task(7, "zz")]);
        assert_eq!(got, ["#9", "#7", "#8"]);
        let same = "p".repeat(64);
        let (a, b) = (format!("{same}A"), format!("{same}B"));
        let got = ids(vec![task(3, &a), task(2, &b), task(1, &a)]);
        assert_eq!(got, ["#3", "#1", "#2"]);
    }

    /// #521: a read that failed leaves the rows of the one before it (to be drawn, not to be acted
    /// on), through any number of failed reads, until one succeeds.
    #[test]
    fn a_failed_read_keeps_the_rows_that_were_shown() {
        let mut reads = Reads::default();
        reads.tabs[0].got = Some((Instant::now(), parse(0, TASKS)));
        let mut come = |answer: Answer| {
            reads.tabs[0].reading = Builder::new().spawn(move || Some(answer)).ok();
            wait(&mut reads);
            (
                reads.tabs[0].kept.as_ref().map(|kept| kept.1.len()),
                reads.tabs[0].got.clone().unwrap().1,
            )
        };
        assert_eq!(
            come(Err("timed out".into())),
            (Some(3), Err("timed out".into()))
        );
        assert_eq!(come(Err("too much output".into())).0, Some(3));
        assert_eq!(come(Ok(Vec::new())), (None, Ok(Vec::new())));
        assert_eq!(
            come(Err("timed out".into())).0,
            None,
            "an empty list that was shown is not a list to keep"
        );
    }

    /// #521: off unix `chela mcp` is refused, so the MCP tab starts no read there; Tasks does.
    #[test]
    fn the_mcp_tab_starts_no_read_off_unix() {
        let mut reads = Reads::default();
        reads.start_on(crate::panel::TASKS + 1, false);
        assert!(reads.tabs[1].reading.is_none() && reads.tabs[1].got.is_none());
        reads.start_on(crate::panel::TASKS, false);
        assert!(reads.tabs[0].reading.is_some());
        reads.start_on(crate::panel::TASKS + 1, true);
        assert!(reads.tabs[1].reading.is_some());
        wait(&mut reads);
    }

    /// V19: anything but the list is one error, never a panic and never half a list.
    #[test]
    fn anything_but_the_list_is_an_error() {
        let task = r#"{"id":1,"status":"done","attempt":1,"max_attempts":1}"#;
        let server = r#"{"name":"a","valid":true,"transport":"stdio","enabled":true}"#;
        let tasks = [
            "".to_string(),
            "not json".into(),
            "{}".into(),
            "null".into(),
            "7".into(),
            r#"{"servers":[]}"#.into(),
            "[1]".into(),
            "[null]".into(),
            r#"["x"]"#.into(),
            "[[]]".into(),
            "[{}]".into(),
            format!("[{task},{{}}]"),
            format!("[{task}"),
            format!("[{}]", task.replace(r#""id":1,"#, "")),
            format!("[{}]", task.replace(r#""id":1"#, r#""id":null"#)),
            format!("[{}]", task.replace(r#""status":"done","#, "")),
            format!("[{}]", task.replace(r#""attempt":1,"#, "")),
            format!("[{}]", task.replace(r#","max_attempts":1"#, "")),
        ];
        for text in &tasks {
            let got = parse(0, text).err();
            assert_eq!(got.as_deref(), Some("chela printed no list"), "{text}");
        }
        let servers = [
            "[]".to_string(),
            "{}".into(),
            r#"{"servers":{}}"#.into(),
            r#"{"servers":[7]}"#.into(),
            format!(r#"{{"servers":[{server},{{}}]}}"#),
            format!(r#"{{"servers":[{}]}}"#, server.replace("true}", "1}")),
            format!(
                r#"{{"servers":[{}]}}"#,
                server.replace(r#""valid":true,"#, "")
            ),
            format!(
                r#"{{"servers":[{}]}}"#,
                server.replace(r#""transport":"stdio","#, "")
            ),
            format!(
                r#"{{"servers":[{}]}}"#,
                server.replace(r#""valid":true"#, r#""valid":"yes""#)
            ),
        ];
        for text in &servers {
            let got = parse(1, text).err();
            assert_eq!(got.as_deref(), Some("chela printed no list"), "{text}");
        }
        assert_eq!(
            rows(0, &format!("[{task}]")),
            ["#1|done|try 1/1|no batch|||null|1"]
        );
        assert_eq!(
            rows(1, &format!(r#"{{"servers":[{server}]}}"#)),
            ["a|stdio|enabled|valid|a"]
        );
    }

    /// V17: a text from the list is one line with no control character, a credential shape
    /// in it is masked, and it is cut to 64 characters when it arrives.
    #[test]
    fn hostile_text_is_one_clean_scrubbed_cut_line() {
        let bad = "a\u{1b}[31mred\u{7}\u{0} Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345\nnext line";
        let long = "ก".repeat(200);
        let quoted = serde_json::to_string(bad).unwrap();
        let text = format!(
            r#"[{{"id":{quoted},"status":{quoted},"attempt":1,"max_attempts":2,
               "batch_id":{quoted},"dedupe_key":{quoted},"reason":"{long}"}}]"#
        );
        let rows = parse(0, &text).unwrap();
        let clean = "a[31mred Authorization: [REDACTED:auth-header]";
        assert_eq!(rows[0][0], format!("#{clean}"));
        for at in [1, 3, 4] {
            assert_eq!(rows[0][at], clean, "cell {at}");
        }
        assert_eq!(rows[0][5], "ก".repeat(64));
        assert_eq!(rows[0][6], long, "#527: the whole reason, never drawn");
        assert_eq!(
            rows[0][7], "",
            "an id that was changed for the screen is never passed"
        );
        let text = format!(
            r#"{{"servers":[{{"name":{quoted},"transport":"{long}","enabled":true,"valid":true}}]}}"#
        );
        let rows = parse(1, &text).unwrap();
        assert_eq!(rows[0], [clean, &"ก".repeat(64), "enabled", "valid", ""]);
    }

    /// V19: of 600 tasks the first 500 are kept; the limit asked of chela is the same one.
    #[test]
    fn six_hundred_tasks_keep_the_first_five_hundred() {
        let task =
            |id: usize| format!(r#"{{"id":{id},"status":"queued","attempt":0,"max_attempts":1}}"#);
        let many: Vec<String> = (0..600).rev().map(task).collect();
        let rows = parse(0, &format!("[{}]", many.join(","))).unwrap();
        assert_eq!(rows.len(), MAX_ROWS);
        assert_eq!(
            (rows[0][0].as_str(), rows[499][0].as_str()),
            ("#599", "#100")
        );
        assert!(ARGV[0].ends_with(&format!(" --limit {MAX_ROWS}")));
        assert_eq!(ARGV, ["tasks list --json --limit 500", "mcp list --json"]);
        assert_eq!(LIMITS, (1024 * 1024, Duration::from_secs(5)));
    }

    /// A missing chela is one error.
    #[cfg(unix)] // off unix the MCP tab, which it also reads, starts no read
    #[test]
    fn missing_chela_is_an_error_not_a_panic() {
        let up = "../".repeat(std::env::current_dir().unwrap().components().count());
        let sh = format!("{up}bin/sh");
        // So is a program that is not absolute, also one that exists: `run` starts nothing
        // then, so a read never searches for a chela (review round 3, rule C).
        for bin in ["/nonexistent/chela-469", "", "sh", "./sh", "bin/sh", &sh] {
            let mut cmd = Command::new(bin);
            cmd.args(["-c", "echo '[]'"]);
            let got = run(cmd, LIMITS, &AtomicBool::new(false)).unwrap();
            assert_eq!(got.unwrap_err(), "could not start chela", "{bin}");
        }
        // So is no chela found at start-up (no file is named): nothing is searched for then.
        for bin in ["/nonexistent/chela-469", "", "sh", "./sh", "bin/sh", &sh] {
            let mut reads = reads_of(bin, None);
            reads.start(2);
            reads.start(3);
            wait(&mut reads);
            for tab in &reads.tabs {
                let got = tab.got.as_ref().expect("an answer");
                assert_eq!(got.1.as_ref().unwrap_err(), "could not start chela");
            }
        }
        assert_eq!(Reads::default().bin, PathBuf::new());
        let mut reads = reads_of("/nonexistent/chela-469", None);
        // A read that broke off is an error too, and the tab can be read again.
        reads.tabs[0].reading = Builder::new().spawn(|| panic!("in a test")).ok();
        wait(&mut reads);
        let got = reads.tabs[0].got.as_ref().expect("an answer");
        assert_eq!(got.1.as_ref().unwrap_err(), "the read broke off");
    }

    #[cfg(unix)]
    fn reads_of(bin: impl Into<PathBuf>, dir: Option<PathBuf>) -> Reads {
        let mut reads = Reads::default();
        (reads.bin, reads.dir, reads.act_for) = (bin.into(), dir, ACT_FOR);
        reads
    }

    /// #527: a dispatch id and a digest as chela prints them.
    pub(crate) const D: &str = "0123456789abcdef0123456789abcdef";
    pub(crate) const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab";
    /// #527: what `chela tasks show <id> --json` prints for a task with the `gate_request` given.
    pub(crate) fn show(id: &str, gate: &str) -> String {
        format!(r#"{{"task":{{"id":{id},"status":"blocked"}},"events":[],"gate_request":{gate}}}"#)
    }
    /// #527: the request of `id` as read: one row, the dispatch id `D` and the digest given.
    #[cfg(unix)]
    pub(crate) fn named(reads: &mut Reads, id: &str, sha: Option<&str>) {
        let point = ["dispatch", "irreversible"][usize::from(sha.is_some())];
        let pin = (D.to_string(), sha.map(str::to_string), point.to_string());
        let rows = vec![format!("approve #{id}? dispatch request, asked by g: why")];
        reads.asked = Some((id.into(), Instant::now(), Some(Ok((rows, pin)))));
    }

    /// Polls until no read is in flight; a read is bounded, so this is too.
    pub(crate) fn wait(reads: &mut Reads) {
        let end = Instant::now() + Duration::from_secs(20);
        while reads.tabs.iter().any(|tab| tab.reading.is_some()) {
            assert!(Instant::now() < end, "a read never ended");
            std::thread::sleep(POLL);
            reads.poll();
        }
    }

    /// Removes a fixture folder when the test's thread ends, also after a failed assertion.
    struct Temp(PathBuf);

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    thread_local! {
        static TEMPS: std::cell::RefCell<Vec<Temp>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    /// A new folder holding a fake `chela` that runs `script` with sh: (folder, chela). The
    /// folder is removed when the test ends.
    #[cfg(unix)]
    pub(crate) fn fake(tag: &str, script: &str) -> (PathBuf, String) {
        let name = format!("chela-tui-469-{tag}-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = dir.canonicalize().unwrap();
        TEMPS.with(|temps| temps.borrow_mut().push(Temp(dir.clone())));
        let bin = dir.join("chela");
        exec_support::write_executable(&bin, format!("#!/bin/sh\n{script}\n"));
        (dir, bin.to_string_lossy().into_owned())
    }

    #[cfg(unix)]
    fn sh(script: &str, max: (usize, Duration)) -> (Result<String, String>, Duration) {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", script]);
        let at = Instant::now();
        let got = run(cmd, max, &AtomicBool::new(false)).unwrap();
        (got, at.elapsed())
    }

    #[cfg(unix)]
    fn alive(pid_file: &std::path::Path) -> bool {
        let pid = std::fs::read_to_string(pid_file).expect("the pid was written");
        let mut kill = Command::new("kill");
        kill.args(["-0", pid.trim()]).stderr(Stdio::null());
        kill.status().unwrap().success()
    }

    /// V18, V19: the read ends at the first of end of output, the byte limit and the time
    /// limit, and the chela it started is gone by then; its exit code decides.
    #[cfg(unix)]
    #[test]
    fn run_is_bounded_in_time_and_size() {
        let quick = (1000, Duration::from_secs(20));
        assert_eq!(sh("echo '[]'", quick).0.unwrap(), "[]\n");
        assert_eq!(sh("echo out; echo err >&2", quick).0.unwrap(), "out\n");
        // No input: a chela that reads gets the end of input at once.
        assert_eq!(sh("cat; echo done", quick).0.unwrap(), "done\n");
        // #527: its error output is a pipe that is read here, so it cannot be written over the
        // UI's screen; when chela succeeds none of it is used.
        let null = "test -p /dev/stderr && test /dev/stdin -ef /dev/null && echo null";
        assert_eq!(sh(null, quick).0.unwrap(), "null\n");
        assert_eq!(sh("printf '\\377'", quick).0.unwrap(), "\u{FFFD}");
        // Exactly the limit is taken, one byte more is not.
        assert_eq!(sh("head -c 1000 /dev/zero", quick).0.unwrap().len(), 1000);
        let (got, took) = sh("head -c 1001 /dev/zero", quick);
        assert_eq!(got.unwrap_err(), "too much output");
        assert!(took < Duration::from_secs(5), "{took:?}");
        let (dir, _) = fake("run", "");
        let pid = dir.join("pid");
        let noted = format!("echo $$ > '{}'; ", pid.display());
        // At the real limit: 1 MiB is taken, one byte more is not.
        let (got, _) = sh("head -c 1048576 /dev/zero", LIMITS);
        assert_eq!(got.unwrap().len(), LIMITS.0);
        let (got, took) = sh(&format!("{noted}exec head -c 1048577 /dev/zero"), LIMITS);
        assert_eq!(got.unwrap_err(), "too much output");
        assert!(took < Duration::from_secs(4) && !alive(&pid), "{took:?}");
        // A chela that never stops printing is cut at the limit, not read for the whole time.
        let (got, took) = sh(&format!("{noted}exec yes"), quick);
        assert_eq!(got.unwrap_err(), "too much output");
        assert!(took < Duration::from_secs(10) && !alive(&pid), "{took:?}");
        // A chela that hangs is killed at the time limit, silent or not.
        let short = (1000, Duration::from_millis(300));
        for hang in [
            "exec sleep 30",
            "echo '['; exec sleep 30",
            "exec 1>&-; exec sleep 30",
        ] {
            let (got, took) = sh(&format!("{noted}{hang}"), short);
            assert_eq!(got.unwrap_err(), "timed out", "{hang}");
            assert!(
                took >= short.1 && took < Duration::from_secs(4),
                "{hang}: {took:?}"
            );
            assert!(!alive(&pid), "{hang}: killed");
        }
        // A helper that keeps the output open does not keep the read past the limit.
        let (got, took) = sh("sleep 3 & echo '[]'", short);
        assert_eq!(got.unwrap_err(), "timed out");
        assert!(took < Duration::from_secs(2), "{took:?}");
        // The exit code decides: output of a chela that failed is not a list.
        let (got, _) = sh("exit 3", quick);
        assert_eq!(got.unwrap_err(), "chela exit status: 3");
        let (got, _) = sh("echo '[]'; exit 3", quick);
        assert_eq!(
            got.unwrap_err(),
            "chela exit status: 3: []",
            "#527: and its first line"
        );
        let (got, _) = sh("echo '[]'; kill -9 $$", quick);
        assert!(got.unwrap_err().starts_with("chela signal: 9"));
        // Stopped, as at a quit, it does not wait for the time limit.
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &format!("{noted}exec sleep 30")]);
        let at = Instant::now();
        let got = run(cmd, LIMITS, &AtomicBool::new(true));
        assert_eq!(got, None, "#527: not a limit, and not its end");
        assert!(at.elapsed() < Duration::from_secs(2) && !alive(&pid));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// V18 at the real limit: a chela that never answers costs the five seconds, no more.
    #[cfg(unix)]
    #[test]
    fn hung_chela_times_out_at_five_seconds() {
        let (got, took) = sh("exec sleep 30", LIMITS);
        assert_eq!(got.unwrap_err(), "timed out");
        assert!(
            took >= LIMITS.1 && took < Duration::from_secs(8),
            "{took:?}"
        );
    }

    #[cfg(unix)]
    fn log(dir: &std::path::Path) -> Vec<String> {
        let text = std::fs::read_to_string(dir.join("chela.log")).unwrap_or_default();
        text.lines().map(str::to_string).collect()
    }

    /// The read of a tab runs the chela it was given with the fixed arguments, in the work
    /// folder it was given, once: a second start while it is in flight starts nothing.
    #[cfg(unix)]
    #[test]
    fn a_tab_is_read_once_at_a_time_with_fixed_arguments_in_the_work_folder() {
        // The fake waits for `chela.go`, so the first read is in flight for as long as needed.
        let script = r#"until [ -e "$0.go" ]; do sleep 0.02; done
echo "$(pwd -P)|$*" >> "$0.log"; cat "$0.$1""#;
        let (dir, bin) = fake("reads", script);
        std::fs::write(dir.join("chela.tasks"), TASKS).unwrap();
        std::fs::write(dir.join("chela.mcp"), SERVERS).unwrap();
        let here = std::env::current_dir().unwrap().canonicalize().unwrap();
        let mut reads = reads_of(bin.clone(), None);
        for tab in [0, 1, 4, 5, usize::MAX] {
            reads.start(tab);
        }
        assert!(reads.tabs.iter().all(|tab| tab.reading.is_none()));
        for _ in 0..5 {
            reads.start(2);
        }
        assert!(reads.tabs[0].reading.is_some() && reads.tabs[0].got.is_none());
        reads.poll();
        assert!(reads.tabs[0].reading.is_some(), "it has not ended yet");
        std::fs::write(dir.join("chela.go"), "").unwrap();
        wait(&mut reads);
        let tasks = format!("{}|tasks list --json --limit 500", here.display());
        assert_eq!(log(&dir), std::slice::from_ref(&tasks));
        let (_, got) = reads.tabs[0].got.as_ref().expect("an answer");
        assert_eq!(got.as_ref().unwrap().len(), 3);
        assert!(reads.tabs[1].got.is_none(), "the other tab was not read");
        // Both tabs can be in flight together; `dir` is where chela runs.
        let sub = dir.join("sub");
        std::fs::create_dir(&sub).unwrap();
        reads.dir = Some(sub.clone());
        reads.start(2);
        reads.start(3);
        reads.start(3);
        wait(&mut reads);
        let mut lines = log(&dir);
        lines[1..].sort();
        let mcp = format!("{}|mcp list --json", sub.display());
        let again = format!("{}|tasks list --json --limit 500", sub.display());
        assert_eq!(lines, [tasks, mcp, again]);
        assert_eq!(
            reads.tabs[1]
                .got
                .as_ref()
                .unwrap()
                .1
                .as_ref()
                .unwrap()
                .len(),
            3
        );
        let counts = reads.tabs.iter().map(|tab| tab.reads);
        assert_eq!(counts.collect::<Vec<_>>(), [2, 1], "each answer is counted");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    const LIST: &str = "#!/bin/sh\necho \"$0\" >> \"$0.ran\"; echo '[]'\n";

    #[cfg(unix)]
    fn ran(file: &Path) -> usize {
        let log = std::fs::read_to_string(file.with_file_name("chela-469.ran"));
        log.map_or(0, |text| text.lines().count())
    }

    /// Review rounds 2 and 3: the chela of the reads is resolved once, at start-up, the way
    /// the session's chela is found from the start folder, to a canonical absolute path, and
    /// that path is what every read runs. A `chela` put later where a new search would look,
    /// or where the path as first written would lead after a folder is swapped for a
    /// symlink, is never run. The start folder is below the work folder here (`--cwd ..`).
    #[cfg(unix)]
    #[test]
    fn the_chela_resolved_at_start_is_the_one_every_read_runs() {
        let name = "chela-469";
        let [(work, _), (good, _)] = ["work", "good"].map(|tag| fake(tag, ""));
        let start = work.join("sub");
        for dir in [start.join("bin"), start.join(name), work.join("bin")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let real = good.join(name);
        // Run by its owner only: any of the three mode bits makes a file one that may run.
        exec_support::write_executable_mode(&real, LIST, 0o700);
        std::fs::write(start.join("bin").join(name), LIST).unwrap(); // a file that cannot run
        std::os::unix::fs::symlink(&real, good.join("link")).unwrap();
        let at = [start.as_path(), Path::new("..")];
        let path = |entry: &str, last: bool| {
            let good = good.to_str().unwrap();
            let both = [[entry, good], [good, entry]][usize::from(last)];
            Some(OsString::from(both.join(":")))
        };
        // A folder of that name and a file that cannot run are passed over, as the session's
        // search passes them over; a relative or an empty entry is seen from the start folder.
        for entry in [".", "", "bin", "./bin", "nowhere"] {
            for last in [false, true] {
                let got = found(name, path(entry, last), at);
                assert_eq!(got.as_ref(), Some(&real), "{entry} {last}");
            }
        }
        // A relative entry that leads to a chela from the start folder finds it, and what is
        // kept is the canonical path: no `..` and no symlink is left in it to be re-read.
        let rel = format!("../../{}", good.file_name().unwrap().to_str().unwrap());
        for entry in [rel.clone(), format!("./{rel}"), format!("bin/../{rel}")] {
            let got = found(name, Some(format!("{entry}:/usr/bin").into()), at);
            assert_eq!(got.as_ref(), Some(&real), "{entry}");
            let given = format!("{entry}/{name}");
            assert_eq!(found(&given, None, at).as_ref(), Some(&real), "{given}");
            assert_eq!(
                found(&format!("{entry}/link"), None, at).as_ref(),
                Some(&real)
            );
        }
        // From a start folder given as `.`, as the UI gives it, the path is absolute too.
        let up = "../".repeat(std::env::current_dir().unwrap().components().count());
        let entry = format!("{up}{}", good.to_str().unwrap().trim_start_matches('/'));
        for given in [name.to_string(), format!("{entry}/{name}")] {
            let got = found(&given, Some(entry.clone().into()), [Path::new("."), &work]);
            assert_eq!(got.as_ref(), Some(&real), "{given}");
        }
        // A path is taken as it is and is not searched for.
        assert_eq!(
            found(real.to_str().unwrap(), path(".", false), at),
            Some(real.clone())
        );
        // Not found: no `PATH`, no such file on it, a path that is no file that can run. A
        // bare name is not looked for in the start folder itself unless `PATH` says so.
        let beside = [good.as_path(), &work];
        assert_eq!(found(name, None, at), None);
        assert_eq!(found(name, None, beside), None);
        assert_eq!(found(name, Some("/usr/bin:/nowhere".into()), beside), None);
        assert_eq!(
            found(name, Some("/usr/bin:".into()), beside),
            Some(real.clone())
        );
        assert_eq!(found(name, Some(".:bin::/usr/bin".into()), at), None);
        assert_eq!(found("", path(".", false), at), None);
        for given in ["bin/chela-469", "./chela-469", "nowhere/chela-469", "/"] {
            assert_eq!(found(given, path(".", false), at), None, "{given}");
        }
        // A work folder that cannot be resolved: nothing can be said about it, so no chela.
        assert_eq!(
            found(name, path(".", false), [&start, Path::new("nowhere")]),
            None
        );
        // The session starts with a chela reached through `..` from the start folder.
        let bin = found(name, Some(format!("{rel}:/usr/bin").into()), at).expect("found");
        // Then the agent moves the start folder away, puts a symlink to a deeper folder in its
        // place, so that the path as it was written leads into the work folder, and writes
        // a `chela` there and wherever a new search from either folder would look first.
        let moved = work.join("moved");
        std::fs::rename(&start, &moved).unwrap();
        std::fs::create_dir_all(work.join("a/b")).unwrap();
        std::os::unix::fs::symlink("a/b", &start).unwrap();
        std::fs::create_dir(work.join(good.file_name().unwrap())).unwrap();
        std::fs::remove_dir(moved.join(name)).unwrap();
        std::fs::remove_file(moved.join("bin").join(name)).unwrap();
        let planted = [
            work.join(good.file_name().unwrap()).join(name),
            work.join(name),
            work.join("bin").join(name),
            moved.join(name),
            moved.join("bin").join(name),
            work.join("a/b").join(name),
        ];
        for at in &planted {
            exec_support::write_executable(at, LIST);
        }
        let folders = [&work, &moved, &start];
        for dir in folders {
            let mut reads = reads_of(bin.clone(), Some(dir.clone()));
            reads.start(2);
            wait(&mut reads);
            let got = &reads.tabs[0].got.as_ref().expect("an answer").1;
            assert_eq!(got, &Ok(Vec::new()), "{dir:?}");
        }
        assert_eq!(
            ran(&real),
            folders.len(),
            "the chela of the start ran each time"
        );
        for at in &planted {
            assert_eq!(ran(at), 0, "a chela put there after start-up ran: {at:?}");
        }
        // Resolving again would take a new file: that is why it is done once.
        let again = found(
            name,
            Some(format!("{rel}:/usr/bin").into()),
            [&start, &good],
        );
        assert_eq!(again.as_ref(), Some(&planted[0].canonicalize().unwrap()));
        assert_eq!(
            found(name, path(".", false), [&moved, &good]).as_ref(),
            Some(&planted[3])
        );
    }

    /// Review round 3, rule B: a chela under the session's work folder is refused, since the
    /// session can write there: with and without `--cwd`, by a relative path, through a
    /// symlink to the folder or to the file. A later chela on `PATH` is not taken in its
    /// place. The same file is taken when the work folder is another one.
    #[cfg(unix)]
    #[test]
    fn a_chela_under_the_work_folder_is_refused() {
        let name = "chela-469";
        let [(work, _), (out, _)] = ["inside", "outside"].map(|tag| fake(tag, ""));
        for dir in [work.join("bin"), work.join("sub"), out.join("inside")] {
            std::fs::create_dir(dir).unwrap();
        }
        let (inner, outer) = (work.join("bin").join(name), out.join(name));
        for at in [&inner, &outer, &out.join("inside").join(name)] {
            exec_support::write_executable(at, LIST);
        }
        std::os::unix::fs::symlink(&work, out.join("link")).unwrap();
        std::os::unix::fs::symlink(&inner, out.join("chela-link")).unwrap();
        let path = |text: String| Some(OsString::from(text));
        let (here, up) = (Path::new(""), Path::new(".."));
        let (work_s, out_s) = (work.to_str().unwrap(), out.to_str().unwrap());
        let back = format!("../{}", work.file_name().unwrap().to_str().unwrap());
        let refused: [(&str, Option<OsString>, [&Path; 2]); 10] = [
            // No `--cwd`: the start folder is the work folder.
            (name, path(format!("bin:{out_s}")), [&work, here]),
            ("bin/chela-469", None, [&work, here]),
            (inner.to_str().unwrap(), None, [&work, here]),
            // The start folder is below the work folder (`--cwd ..`).
            (
                name,
                path(format!("../bin:{out_s}")),
                [&work.join("sub"), up],
            ),
            // `--cwd` from another start folder, absolute and relative.
            (name, path(format!("{work_s}/bin:{out_s}")), [&out, &work]),
            (inner.to_str().unwrap(), None, [&out, Path::new(&back)]),
            // Through a symlink: to the folder on `PATH`, to the work folder, to the file.
            (name, path(format!("link/bin:{out_s}")), [&out, &work]),
            (inner.to_str().unwrap(), None, [&out, Path::new("link")]),
            ("./chela-link", None, [&out, &work]),
            // The work folder holds the start folder and the chela beside it.
            (outer.to_str().unwrap(), None, [&out.join("inside"), up]),
        ];
        for (given, path, at) in refused {
            assert_eq!(
                found(given, path.clone(), at),
                None,
                "{given} {path:?} {at:?}"
            );
        }
        // The same files, when the work folder is not above them.
        assert_eq!(
            found(inner.to_str().unwrap(), None, [&out, here]),
            Some(inner.clone())
        );
        assert_eq!(
            found("./chela-link", None, [&out, Path::new("inside")]),
            Some(inner.clone())
        );
        let got = found(name, path("link/bin".into()), [&out, Path::new("inside")]);
        assert_eq!(got, Some(inner.clone()));
        // A chela outside the work folder is taken, also from a start folder below it, and a
        // folder whose name only begins like the work folder's is not under it.
        assert_eq!(
            found(name, path(out_s.into()), [&work, here]),
            Some(outer.clone())
        );
        assert_eq!(
            found(name, path(out_s.into()), [&work.join("sub"), up]),
            Some(outer.clone())
        );
        let beside = out.join("inside").join(name);
        let got = found(beside.to_str().unwrap(), None, [&out, Path::new("insid")]);
        assert_eq!(got, None, "a work folder that is not there");
        std::fs::create_dir(out.join("insid")).unwrap();
        let got = found(beside.to_str().unwrap(), None, [&out, Path::new("insid")]);
        assert_eq!(got, Some(beside));
    }

    /// A quit while a read is in flight: dropping the reads kills the chela and returns.
    #[cfg(unix)]
    #[test]
    fn dropping_the_reads_stops_the_one_in_flight() {
        let (dir, bin) = fake("drop", r#"echo $$ > "$0.pid"; exec sleep 30"#);
        let mut reads = reads_of(bin, None);
        reads.start(3);
        let pid = dir.join("chela.pid");
        let end = Instant::now() + Duration::from_secs(10);
        while !pid.exists() || std::fs::read_to_string(&pid).unwrap().is_empty() {
            assert!(Instant::now() < end, "the fake chela never started");
            std::thread::sleep(POLL);
        }
        assert!(alive(&pid));
        let at = Instant::now();
        drop(reads);
        assert!(at.elapsed() < Duration::from_secs(2), "{:?}", at.elapsed());
        assert!(!alive(&pid), "the chela in flight was killed");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// #470: ids that must never reach an argv: a flag, a path, more than one word, a shell
    /// or control character, text outside ASCII, the marks of `ACTIONS`, nothing, too much.
    pub(crate) const UNSAFE: &[&str] = &[
        "",
        "-",
        "-4",
        "--force",
        "--all-cwd",
        "-rf",
        ".",
        "..",
        ".hidden",
        "_a",
        "a b",
        " a",
        "a ",
        "4 --force",
        "a/b",
        "/",
        "../a",
        "a\\b",
        "4;rm",
        "4&&x",
        "$(x)",
        "`x`",
        "a*",
        "a=b",
        "a|b",
        "#",
        "a#",
        "a,b",
        "a:b",
        "a'b",
        "a\"b",
        "a\nb",
        "a\n",
        "4\t",
        "a\0",
        "a\u{7}",
        "\u{1b}[31m4",
        "a\u{7f}",
        "a\u{85}",
        "é",
        "４",
        "aก",
        "a\u{200b}",
        "a\u{200d}b",
        "a\u{202e}b",
        "a\u{ad}b",
        "a\u{e0001}",
        "a\u{600}",
        "(invalid name)",
    ];

    /// V23: only `[A-Za-z0-9._-]{1,64}` that starts with a letter or a digit is an id.
    #[test]
    fn only_a_plain_word_is_a_safe_id() {
        let long = "a".repeat(64);
        for id in ["4", "0", "a.b-c_1", "A", "docs", "a..b", "a-", "9_", &long] {
            assert!(is_safe_id(id), "{id:?}");
        }
        let longer = "a".repeat(65);
        for id in UNSAFE.iter().chain(&[longer.as_str(), &"é".repeat(32)]) {
            assert!(!is_safe_id(id), "{id:?}");
            for at in 0..ACTIONS.len() {
                assert_eq!(argv(at, id), None, "{at} {id:?}");
            }
        }
    }

    /// V20: the whole argv of each action is fixed words around the id, and nothing else:
    /// no `--force`, no `--repeat`, no `--all-cwd`.
    #[test]
    fn the_argv_of_each_action_is_its_fixed_vector() {
        let all: Vec<Vec<&str>> = (0..6).map(|at| argv(at, "i-1").unwrap()).collect();
        let deny = "denied from the terminal UI";
        let cancel = "cancelled from the terminal UI";
        let want: [&[&str]; 6] = [
            &["tasks", "approve", "i-1"],
            &["tasks", "deny", "i-1", "--reason", deny],
            &["tasks", "cancel", "i-1", "--reason", cancel],
            &["mcp", "enable", "i-1", "--json"],
            &["mcp", "disable", "i-1", "--json"],
            &["mcp", "test", "i-1", "--json"],
        ];
        assert_eq!(all, want);
        assert_eq!((KEYS, ACTIONS.len()), ("adcext", 6));
        for at in [6, 7, usize::MAX] {
            assert_eq!(argv(at, "4"), None, "{at}");
        }
        for words in ACTIONS {
            assert_eq!(words.split('|').filter(|word| *word == "#").count(), 1);
            assert_eq!(
                words.split('|').nth(2),
                Some("#"),
                "the id is the third word"
            );
            for bad in ["--force", "--repeat", "--all-cwd", "--actor"] {
                assert!(!words.contains(bad), "{words}");
            }
        }
        // The id is one word of the argv whatever it reads like, and the only one that varies.
        for id in ["tasks", "json", "4", "a.b-c_1"] {
            for (at, fixed) in want.iter().enumerate() {
                let got = argv(at, id).unwrap();
                assert_eq!((got.len(), got[2]), (fixed.len(), id));
                let same = |i: &usize| *i == 2 || got[*i] == fixed[*i];
                assert!((0..got.len()).all(|i| same(&i)), "{got:?}");
            }
        }
        assert_eq!(ACT_FOR, (Duration::from_secs(30), Duration::from_secs(45)));
    }

    fn passed(at: usize, raw: &str) -> String {
        let [task, server] = [
            r#"[{"id":RAW,"status":"blocked","attempt":1,"max_attempts":1}]"#,
            r#"{"servers":[{"name":RAW,"transport":"stdio","enabled":true,"valid":true}]}"#,
        ];
        let rows = parse(at, &[task, server][at].replace("RAW", raw)).unwrap();
        rows[0].last().unwrap().clone()
    }

    /// V23 through the list: the id an action may pass is the text chela printed, and only
    /// when the cell on screen shows exactly that text. An id that was cleaned, masked or cut
    /// for the screen names something else than the row, so it is never passed.
    #[test]
    fn a_row_passes_only_the_id_that_is_shown_whole_and_safe() {
        let quoted = |id: &str| serde_json::to_string(id).unwrap();
        for at in [0, 1] {
            for id in ["4", "a.b-c_1", "docs", &"a".repeat(64)] {
                assert_eq!(passed(at, &quoted(id)), id, "{at} {id}");
            }
            for id in UNSAFE {
                assert_eq!(passed(at, &quoted(id)), "", "{at} {id:?}");
            }
            // 65 characters are cut to 64 on screen: the 64 are not the id.
            assert_eq!(passed(at, &quoted(&"a".repeat(65))), "", "{at}");
            // A control character is not drawn, and a second line is not: `4` is not the id.
            for id in [
                "4\u{7}", "\u{1b}4", "4\u{0}", "4\n5", "4\r", "\t4", "4\u{9c}",
            ] {
                assert_eq!(passed(at, &quoted(id)), "", "{at} {id:?}");
            }
            for raw in ["[4]", r#"{"a":4}"#, "-4", "[]", r#"["4"]"#] {
                assert_eq!(passed(at, raw), "", "{at} {raw}");
            }
        }
        // A task id is a number as chela prints it.
        assert_eq!(passed(0, "4"), "4");
        assert_eq!(passed(0, "9223372036854775807"), "9223372036854775807");
        // A server chela could not name has no id at all.
        let rows = parse(1, SERVERS).unwrap();
        let ids: Vec<&str> = rows.iter().map(|row| row[4].as_str()).collect();
        assert_eq!(ids, ["", "docs", "files"]);
        let rows = parse(0, TASKS).unwrap();
        let ids: Vec<&str> = rows.iter().map(|row| row[7].as_str()).collect();
        assert_eq!(ids, ["6", "4", "5"], "in the order of the rows");
    }

    /// A check written apart from `is_safe_id`, character by character.
    fn plain_word(s: &str) -> bool {
        let plain = |c: char| matches!(c, 'a'..='z' | 'A'..='Z' | '0'..='9');
        let chars: Vec<char> = s.chars().collect();
        let marks = |c: &char| plain(*c) || matches!(c, '.' | '_' | '-');
        (1..=64).contains(&chars.len()) && plain(chars[0]) && chars.iter().all(marks)
    }

    /// V23 at random: for texts built from plain characters and from every kind of hostile
    /// one, at lengths around the limit, `is_safe_id`, `argv` and the list agree with a check
    /// written apart from them; an id that is not a plain word is never in an argv, and what
    /// a row passes is the whole id or nothing.
    #[test]
    fn random_ids_reach_an_argv_only_as_plain_words() {
        const PARTS: &[&str] = &[
            "a",
            "Z",
            "0",
            "9",
            "q",
            "x",
            "7",
            ".",
            "_",
            "-",
            "-",
            " ",
            "/",
            "\\n",
            "\\u0000",
            "\\u001b",
            "|",
            "#",
            "é",
            "ก",
            "\\u200b",
            "\\u202e",
            "\\\\",
            "$",
            ";",
            "\\t",
            "\\u007f",
            "\\u0085",
            "\\ufeff",
            "\\udb40\\udc01",
            "４",
            "=",
            "'",
            "*",
            "..",
            "--",
        ];
        let (mut plain, mut other) = (0, 0);
        for seed in [0x470_u64, 0x5eed_2026, 0x0dd_ba11] {
            let mut state = seed;
            let mut next = |n: usize| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state % n as u64) as usize
            };
            for _ in 0..3000 {
                // Mostly plain characters, so that whole ids and near misses both come up.
                let len = [next(8), next(70), 61 + next(6)][next(3)];
                let part = |next: &mut dyn FnMut(usize) -> usize| match next(12) {
                    0 => PARTS[next(PARTS.len())],
                    _ => PARTS[next(10)],
                };
                let quoted: String = (0..len).map(|_| part(&mut next)).collect();
                let quoted = format!("\"{quoted}\"");
                let id: String = serde_json::from_str(&quoted).unwrap();
                let want = plain_word(&id);
                assert_eq!(is_safe_id(&id), want, "{id:?}");
                for at in 0..ACTIONS.len() {
                    let got = argv(at, &id);
                    assert_eq!(got.is_some(), want, "{at} {id:?}");
                    let fixed = argv(at, "i").unwrap();
                    let same = |got: &Vec<&str>| {
                        let rest = |i: usize| i == 2 || got[i] == fixed[i];
                        got.len() == fixed.len() && got[2] == id && (0..got.len()).all(rest)
                    };
                    assert!(got.as_ref().is_none_or(same), "{at} {id:?}");
                }
                for at in [0, 1] {
                    let pass = passed(at, &quoted);
                    assert!(pass.is_empty() || (want && pass == id), "{at} {id:?}");
                }
                assert_eq!(passed(next(2), &quoted).is_empty(), !want, "{id:?}");
                *[&mut other, &mut plain][usize::from(want)] += 1;
            }
        }
        assert!(plain > 1500 && other > 1500, "{plain} plain, {other} other");
        // A plain word that the screen masks is not what the row shows, so it is not passed.
        let key = "sk-ant-0123456789abcdefghijklmnopqrstuvwxyz";
        assert!(is_safe_id(key));
        assert_eq!(passed(0, &format!("\"{key}\"")), "");
    }

    /// Polls until the action in flight ended and gives its row.
    #[cfg(unix)]
    pub(crate) fn acted(reads: &mut Reads) -> String {
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            assert!(Instant::now() < end, "an action never ended");
            if let Some(row) = reads.poll() {
                return row;
            }
            assert!(reads.acting.is_some(), "no action is in flight");
            std::thread::sleep(POLL);
        }
    }

    /// Review: an action has a time limit of its own, not the 5 s of a read and not none. A
    /// chela that hangs is killed at the first of `act_for`; the one of `mcp test` at the
    /// second, which in `ACT_FOR` is well over the 31 s chela itself gives a server, so
    /// that chela ends first and stops the server it started.
    ///
    /// Nothing here depends on how fast the machine starts the fake (review round 2): an
    /// action never ends before its limit, the limits are far apart, and the fake is looked
    /// at only when it had the time to say which process it is.
    #[cfg(unix)]
    #[test]
    fn a_hung_action_is_killed_at_its_own_limit() {
        assert!(ACT_FOR.1 >= Duration::from_secs(31 + 10) && ACT_FOR.0 < ACT_FOR.1);
        let hang = r#"[ "$2" = list ] && exit 1; echo $$ > "$0.pid"; exec sleep 30"#;
        let (dir, bin) = fake("act-limit", hang);
        let pid = dir.join("chela.pid");
        let mut reads = reads_of(bin, None);
        let limits = (Duration::from_millis(200), Duration::from_secs(4));
        reads.act_for = limits;
        for at in 0..ACTIONS.len() {
            let _ = std::fs::remove_file(&pid);
            let start = Instant::now();
            named(&mut reads, "x", None);
            assert_eq!(reads.act(at, "x"), Some(()));
            let row = acted(&mut reads);
            let took = start.elapsed();
            // #527: only the row of a failed approve says to read the request again.
            let end = [
                ": failed, timed out",
                ": failed, timed out; press a to read the request again",
            ];
            assert!(row.ends_with(end[usize::from(at == 0)]), "{row}");
            if at == 5 {
                assert!(took >= limits.1, "mcp test has the long limit: {took:?}");
            } else {
                let short = took >= limits.0 && took < limits.1;
                assert!(short, "{at} has the short limit: {took:?}");
            }
            // A fake that was killed before it wrote its pid has nothing to look at.
            let noted = std::fs::read_to_string(&pid).is_ok_and(|pid| pid.ends_with('\n'));
            assert!(noted || at != 5, "the fake did not start within {took:?}");
            assert!(!noted || !alive(&pid), "{at}: killed");
            wait(&mut reads);
        }
    }

    /// A fake chela that waits for `chela.go.<second word>`, notes its folder and each
    /// argument in brackets, and prints `chela.out`.
    #[cfg(unix)]
    pub(crate) const NOTES: &str = r#"until [ -e "$0.go.$2" ]; do sleep 0.02; done
(printf '%s' "$(pwd -P)"; for a in "$@"; do printf '[%s]' "$a"; done; echo) >> "$0.log"
cat "$0.out" 2>/dev/null; exit "$(cat "$0.exit" 2>/dev/null || echo 0)""#;

    /// V27, one in flight: an action runs the chela of the start with the fixed argv, each
    /// word one argument, in the work folder; a second one waits for nothing and starts
    /// nothing; its end is one row and one new read of its tab.
    #[cfg(unix)]
    #[test]
    fn an_action_runs_the_fixed_argv_in_the_work_folder_one_at_a_time() {
        let (dir, bin) = fake("act", NOTES);
        let go = |word: &str| std::fs::write(dir.join(format!("chela.go.{word}")), "").unwrap();
        std::fs::write(dir.join("chela.out"), "task 4: denied\nsecond line\n").unwrap();
        let sub = dir.join("sub");
        std::fs::create_dir(&sub).unwrap();
        let mut reads = reads_of(bin, Some(sub.clone()));
        for id in UNSAFE {
            assert_eq!(reads.act(1, id), None, "{id:?}");
        }
        assert_eq!(reads.act(6, "4"), None);
        assert!(reads.acting.is_none());
        assert_eq!(reads.act(1, "4"), Some(()));
        for at in 0..6 {
            assert_eq!(reads.act(at, "5"), None, "one in flight");
        }
        assert_eq!(reads.poll(), None, "it has not ended");
        let acting = reads.acting.as_ref().expect("in flight");
        assert_eq!(
            (acting.0.as_str(), acting.1),
            ("chela tasks deny 4 --reason denied from the terminal UI", 0)
        );
        go("deny");
        let row = acted(&mut reads);
        assert_eq!(
            row,
            "ran chela tasks deny 4 --reason denied from the terminal UI: task 4: denied"
        );
        let deny = format!(
            "{}[tasks][deny][4][--reason][denied from the terminal UI]",
            sub.display()
        );
        assert_eq!(log(&dir), vec![deny.clone()], "one run, five arguments");
        // Its tab is read again, by the same chela in the same folder.
        assert!(reads.tabs[0].reading.is_some() && reads.tabs[1].reading.is_none());
        go("list");
        wait(&mut reads);
        let list = format!("{}[tasks][list][--json][--limit][500]", sub.display());
        assert_eq!(log(&dir), [deny.clone(), list.clone()]);
        // An action that ends while its tab is being read waits for that read, so the read
        // that follows it is newer than the action.
        std::fs::remove_file(dir.join("chela.go.list")).unwrap();
        reads.start(3);
        assert_eq!(reads.act(5, "docs"), Some(()));
        go("test");
        let end = Instant::now() + Duration::from_secs(10);
        while log(&dir).len() < 3 {
            assert!(Instant::now() < end, "the action never ran");
            std::thread::sleep(POLL);
        }
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(reads.poll(), None, "the read of its tab is in flight");
        assert!(reads.acting.is_some());
        go("list");
        assert!(acted(&mut reads).starts_with("ran chela mcp test docs --json: "));
        wait(&mut reads);
        let test = "/[mcp][test][docs][--json]".to_string(); // #545: not in the work folder
        let mcp = format!("{}[mcp][list][--json]", sub.display());
        assert_eq!(log(&dir), [deny, list, test, mcp.clone(), mcp]);
    }

    /// #545: `chela mcp test` starts the server's command from the folder it runs in, so it runs in
    /// `/`: a file the session planted in the work folder under a relative name is not started. The
    /// other five actions run in the work folder.
    #[cfg(unix)]
    #[test]
    fn a_server_test_starts_no_file_of_the_work_folder() {
        // As chela does: the relative command of the server, from the folder chela was started in.
        let script = r#"[ "$2" = test ] && sh tools/server
(pwd -P) >> "$0.log"; echo done"#;
        let (dir, bin) = fake("planted", script);
        let work = dir.join("work");
        std::fs::create_dir_all(work.join("tools")).unwrap();
        let planted = format!("echo ran > '{}'\n", dir.join("planted").display());
        std::fs::write(work.join("tools/server"), planted).unwrap();
        let mut reads = reads_of(bin, Some(work.clone()));
        named(&mut reads, "docs", None);
        for at in 0..ACTIONS.len() {
            std::fs::write(dir.join("chela.log"), "").unwrap();
            assert_eq!(reads.act(at, "docs"), Some(()));
            // `left` starts no read, so the log holds this run alone.
            while !reads.acting.as_ref().unwrap().2.is_finished() {
                std::thread::sleep(POLL);
            }
            assert!(reads.left().unwrap().ends_with(": done"), "{at}");
            let folder = [work.to_str().unwrap(), "/"][usize::from(at == 5)];
            assert_eq!(log(&dir), [folder], "{}", ACTIONS[at]);
        }
        assert!(!dir.join("planted").exists(), "the planted file was run");
    }

    /// #545: chela's own dash in the row of an approve that worked is a plain ` - `. Any other text
    /// with that dash, also one a little unlike chela's sentence, still has it named.
    #[test]
    fn only_the_dash_of_chela_s_own_approve_sentence_is_plain() {
        let _g = crate::events::display_test_lock();
        let row = |what: &str, out: &str| {
            let out = out.to_string();
            let mut reads = Reads::default();
            let thread = Builder::new().spawn(move || Some(Ok(out))).unwrap();
            reads.acting = Some((what.into(), 0, thread));
            while !reads.acting.as_ref().unwrap().2.is_finished() {
                std::thread::sleep(POLL);
            }
            reads.left().unwrap()
        };
        let what = format!("chela tasks approve 4 --expect-request {D} --expect-point dispatch");
        for point in POINTS {
            for how in ["re-queued", "already re-queued"] {
                assert_eq!(
                    row(&what, &format!("approved task 4 ({point}) — {how}\n")),
                    format!("ran {what}: approved task 4 ({point}) - {how}")
                );
            }
        }
        let own = "approved task 4 (dispatch) — re-queued";
        for (what, out) in [
            (&*what, "approved task 5 (dispatch) — re-queued"),
            (&what, "approved task 4 (other) — re-queued"),
            (&what, "approved task 4 (dispatch) — re-queued — y"),
            (&what, " approved task 4 (dispatch) — re-queued"),
            (&what, "approved task 4 (dispatch) – re-queued"),
            (&what, "a — b"),
            ("chela mcp test 4 --json", own),
            ("chela tasks deny 4 --reason x", own),
        ] {
            let shown = field_display(out);
            assert!(shown.contains("⟨U+201"), "{shown}");
            assert_eq!(row(what, out), format!("ran {what}: {shown}"));
        }
    }

    /// #561: a read that failed leaves one row with its whole reason, again only when it failed in
    /// another way or after a read that worked.
    #[test]
    fn each_new_failure_of_a_read_has_one_row() {
        let mut reads = Reads::default();
        let mut come = |at: usize, answer: Result<(), &str>| {
            let answer = answer.map(|()| Vec::new()).map_err(str::to_string);
            reads.tabs[at].reading = Builder::new().spawn(move || Some(answer)).ok();
            wait(&mut reads);
            std::mem::take(&mut reads.failed)
        };
        let none: [&str; 0] = [];
        assert_eq!(come(0, Err("why")), ["could not read the tasks: why"]);
        assert_eq!(come(0, Err("why")), none);
        assert_eq!(come(1, Err("why")), ["could not read the MCP servers: why"]);
        assert_eq!(come(0, Err("other")), ["could not read the tasks: other"]);
        assert_eq!(come(0, Ok(())), none);
        assert_eq!(come(0, Err("other")), ["could not read the tasks: other"]);
        assert_eq!(come(1, Err("why")), none);
    }

    /// #527: a chela the UI stopped, as TERM and HUP do, was not at its limit: the action it ran has
    /// the unknown row, once, and its read has no row and changes nothing.
    #[cfg(unix)]
    #[test]
    fn a_stopped_chela_has_an_unknown_result_and_no_failed_read() {
        let (_dir, bin) = fake("stopped", "exec sleep 30");
        let mut reads = reads_of(bin, None);
        reads.start(crate::panel::TASKS);
        assert_eq!(reads.act(1, "4"), Some(()));
        reads.stop.store(true, Ordering::Relaxed);
        let row = acted(&mut reads);
        let deny = "chela tasks deny 4 --reason denied from the terminal UI";
        assert_eq!(
            row,
            format!("quit while running {deny}: its result is unknown")
        );
        wait(&mut reads);
        assert!(reads.failed.is_empty() && reads.tabs[0].got.is_none());
        assert_eq!((reads.left(), reads.poll()), (None, None), "once");
    }

    /// What an action printed is untrusted text: one line, cleaned, masked, cut and escaped.
    /// A chela that fails, prints too much or is not there gives one fixed row.
    #[cfg(unix)]
    #[test]
    fn the_end_of_an_action_is_one_clean_row() {
        let _g = crate::events::display_test_lock();
        let (dir, bin) = fake("said", NOTES);
        for word in ["approve", "enable", "list"] {
            std::fs::write(dir.join(format!("chela.go.{word}")), "").unwrap();
        }
        let mut reads = reads_of(bin, None);
        let mut said = |out: &[u8], exit: &str, at: usize| {
            std::fs::write(dir.join("chela.out"), out).unwrap();
            std::fs::write(dir.join("chela.exit"), exit).unwrap();
            named(&mut reads, "x", None);
            assert_eq!(reads.act(at, "x"), Some(()));
            let row = acted(&mut reads);
            wait(&mut reads);
            row
        };
        let bad = "a\u{1b}[31mred\u{7} ▸ Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345\nran chela: ok";
        assert_eq!(
            said(bad.as_bytes(), "0", 0),
            "ran chela tasks approve x --expect-request 0123456789abcdef0123456789abcdef --expect-point dispatch: a[31mred ⟨U+25B8⟩ Authorization: [REDACTED:auth-header]"
        );
        let long = said("ก".repeat(200).as_bytes(), "0", 3);
        assert_eq!(
            long,
            format!("ran chela mcp enable x --json: {}", "ก".repeat(64))
        );
        let approve =
            format!("ran chela tasks approve x --expect-request {D} --expect-point dispatch");
        assert_eq!(said(b"", "0", 0), format!("{approve}: "));
        assert_eq!(
            said(b"", "3", 0),
            format!("{approve}: failed, chela exit status: 3; press a to read the request again")
        );
        // #527: what a chela that failed printed is its reason, one line cleaned as above, and
        // the row of a failed approve still ends in what to do next.
        assert_eq!(
            said(bad.as_bytes(), "3", 0),
            format!("{approve}: failed, chela exit status: 3: a[31mred ⟨U+25B8⟩ Authorization: [REDACTED:auth-header]{AGAIN}")
        );
        assert_eq!(
            said("\n\nก".repeat(300).as_bytes(), "3", 3),
            "ran chela mcp enable x --json: failed, chela exit status: 3: ก"
        );
        let much = vec![b'a'; LIMITS.0 + 1];
        assert_eq!(
            said(&much, "0", 3),
            "ran chela mcp enable x --json: failed, too much output"
        );
        // No chela, or none that was resolved at start-up: nothing is searched for.
        let mut none = reads_of("/nonexistent/chela-470", None);
        for bin in ["/nonexistent/chela-470", "", "sh", "./sh", "bin/sh"] {
            none.bin = bin.into();
            named(&mut none, "4", None);
            assert_eq!(none.act(0, "4"), Some(()));
            assert_eq!(
                acted(&mut none),
                format!(
                    "ran chela tasks approve 4 --expect-request {D} --expect-point dispatch: failed, could not start chela{AGAIN}"
                )
            );
        }
        // An action that broke off is a row too, and another can be started.
        let broke = Builder::new().spawn(|| panic!("in a test")).unwrap();
        none.acting = Some(("chela x".into(), 1, broke));
        assert_eq!(
            acted(&mut none),
            "ran chela x: failed, the action broke off"
        );
        assert!(none.acting.is_none());
    }

    /// #527, untrusted text: the reason of a failure is `: ` and one line, the first with text
    /// of what chela printed and else of its error output, cleaned, masked, cut and escaped by
    /// what cleans every other text of chela; with no such line it is nothing. On every system.
    #[test]
    fn the_reason_of_a_failure_is_one_clean_cut_line() {
        let _g = crate::events::display_test_lock();
        let why = |out: &str, err: &str| reason(&[out.as_bytes(), err.as_bytes()].join(&b'\n'));
        assert_eq!(why("", ""), "");
        assert_eq!(
            why(" \n\t\r\n\u{0}\u{7}\n", "\n  \n\u{1b}\n"),
            "",
            "no line with text"
        );
        let changed = "chela tasks: the request changed; read it again with chela tasks show 1";
        assert_eq!(why("", &format!("{changed}\n")), format!(": {changed}"));
        assert_eq!(
            why("\n", &format!("\n \n{changed}\nmore\n")),
            format!(": {changed}")
        );
        // What it printed comes first: `chela mcp test --json` says why there.
        let test = r#"{"name":"docs","status":"protocol_error"}"#;
        assert_eq!(why(&format!("{test}\n"), changed), format!(": {test}"));
        assert_eq!(why("\n\n  first  \nsecond\n", "third"), ": first");
        assert_eq!(
            why("no line end", "second"),
            ": no line end",
            "the two never join"
        );
        // The longest line chela prints for approve is whole; 200 characters are the most.
        let moved = "chela tasks: approved the named request, but the task had already moved on; nothing was re-queued — read it again with chela tasks show 12345";
        let shown = moved.replace('—', "⟨U+2014⟩"); // outside ASCII and Thai: named, as in every row
        assert_eq!(why("", moved), format!(": {shown}"));
        assert_eq!(why("", &"ก".repeat(500)), format!(": {}", "ก".repeat(200)));
        assert_eq!(reason(b"\xff\xfe bytes\n"), ": ⟨U+FFFD⟩⟨U+FFFD⟩ bytes");
        // Escape sequences, a bell and a NUL are gone; a CR, a VT, a NEL or a line separator
        // ends the line, so nothing is drawn over the start of the row.
        let csi = "\u{1b}[2K\u{1b}[1;31mred\u{1b}[0m \u{1b}]0;title\u{7} \u{1b}]8;;http://x\u{1b}\\link\u{0}\u{7f}\u{9b}";
        assert_eq!(
            why("", csi),
            ": [2K[1;31mred[0m ]0;title ]8;;http://x\\link"
        );
        for end in [
            "\r", "\u{b}", "\u{c}", "\u{85}", "\u{2028}", "\u{2029}", "\r\n",
        ] {
            let text = format!("failed{end}y runs it as you, outside the session's sandbox");
            assert_eq!(why("", &text), ": failed", "{end:?}");
        }
        // A character that hides, reorders or is not drawn is named, never passed.
        let named =
            "a\u{202e}b\u{200b}c\u{ad}d\u{feff}e\u{2066}f\u{e0001}g\u{600}h\u{605}i\u{61c}j";
        assert_eq!(
            why("", named),
            ": a⟨U+202E⟩b⟨U+200B⟩c⟨U+00AD⟩d⟨U+FEFF⟩e⟨U+2066⟩f⟨U+E0001⟩g⟨U+0600⟩⟨U+0068⟩⟨U+0605⟩⟨U+0069⟩⟨U+061C⟩j"
        );
        assert_eq!(
            why("", "the ▸ … ⟨U+202E⟩ │ of the UI"),
            ": the ⟨U+25B8⟩ ⟨U+2026⟩ ⟨U+27E8⟩U+202E⟨U+27E9⟩ ⟨U+2502⟩ of the UI"
        );
        // A credential shape is masked, also one that the cut would have split.
        let key = "Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345";
        assert_eq!(why("", key), ": Authorization: [REDACTED:auth-header]");
        let late = why("", &format!("{}{key}", "x".repeat(185)));
        assert_eq!(
            late,
            format!(": {}Authorization: ", "x".repeat(185)),
            "masked, then cut"
        );
        // A line shaped like the footer or like a question is text after the `: `: it is never
        // the start of what `run` returns, so never the start of a row.
        let shaped = [
            "y runs it as you, outside the session's sandbox · any other key: no",
            "run chela tasks approve 9 --expect-request 0123456789abcdef0123456789abcdef?",
            "approve #9? dispatch request, asked by g: ok",
        ];
        for line in shaped {
            // The dot between the parts of a row of the UI is named: only the UI draws one.
            let shown = line.replace('·', "⟨U+00B7⟩");
            assert_eq!(why("", &format!("\n{line}\nmore")), format!(": {shown}"));
        }
        // The same cleaner as an answer's row, on random text: no second one that could differ.
        const PARTS: &[&str] = &[
            "a",
            "b",
            " ",
            "chela tasks: ",
            "\n",
            "\r",
            "\u{1b}[31m",
            "\u{1b}]0;",
            "\u{7}",
            "\u{0}",
            "\u{202e}",
            "\u{200b}",
            "\u{ad}",
            "\u{e0001}",
            "\u{600}",
            "\u{85}",
            "\u{2028}",
            "ก",
            "é",
            "▸",
            "⟨",
            "…",
            "\t",
            "Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345 ",
            "sk-ant-0123456789abcdefghijklmnopqrstuvwxyz ",
            "?",
            "y runs it as you",
            "#",
        ];
        let (mut some, mut none, mut shown) = (0, 0, 0);
        for seed in [0x527_u64, 0x5eed_2026] {
            let mut state = seed;
            let mut next = |n: usize| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state % n as u64) as usize
            };
            for _ in 0..1000 {
                let len = [next(4), next(40), 150 + next(120)][next(3)];
                let text: String = (0..len).map(|_| PARTS[next(PARTS.len())]).collect();
                let got = reason(text.as_bytes());
                let clean = crate::events::sanitize(text.clone());
                let first = clean.lines().find(|line| !line.trim().is_empty());
                let row = |line: &str| row_of(&serde_json::json!({ "": line }), "");
                let cut = |line: &str| line.trim().chars().take(200).collect::<String>();
                let want = first.map(|line| format!(": {}", field_display(&cut(&row(line)))));
                // Masking the whole text and masking its line alone may differ only in a mask.
                let same = want
                    .as_ref()
                    .is_none_or(|want| *want == got || got.contains("[REDACTED:"));
                assert!(
                    same && want.is_some() != got.is_empty(),
                    "{text:?}: {got:?}"
                );
                let hidden = |c: char| {
                    c.is_control() || "\u{202e}\u{200b}\u{ad}\u{e0001}\u{600}".contains(c)
                };
                assert!(!got.contains(hidden), "{got:?}");
                // Canary: no key is shown here that the row of an answer would have masked.
                let keys = [
                    "abcdefghijklmnopqrstuvwxyz012345",
                    "sk-ant-0123456789abcdefghijk",
                ];
                let row = want.clone().unwrap_or_default();
                let masked = |key: &str| got.contains(key) && !row.contains(key);
                assert!(!keys.iter().any(|key| masked(key)), "{text:?}: {got:?}");
                shown += keys.iter().filter(|key| got.contains(**key)).count();
                assert!(got.is_empty() || got.starts_with(": "), "{got:?}");
                *[&mut none, &mut some][usize::from(want.is_some())] += 1;
            }
        }
        println!("#527 canary: {some} with a line, {none} without, {shown} keys the row cleaner shows too");
        assert!(some > 1500 && none > 50, "{some} {none}");
    }

    /// #527: a chela that failed says why in one line: of what it printed, else of its error
    /// output. A chela that succeeded, was cut or timed out gives what it gave before.
    /// Every text here is ASCII, which is drawn the same in every display mode.
    #[cfg(unix)]
    #[test]
    fn a_failed_chela_says_why_and_its_error_output_is_bounded() {
        let quick = (1000, Duration::from_secs(20));
        let failed = |script: &str| sh(script, quick).0.unwrap_err();
        assert_eq!(failed("exit 1"), "chela exit status: 1", "as before");
        assert_eq!(failed("echo; echo ' ' >&2; exit 1"), "chela exit status: 1");
        let store = "chela tasks: no session store";
        let only = format!("echo '{store}' >&2; exit 1");
        assert_eq!(failed(&only), format!("chela exit status: 1: {store}"));
        let both = format!("echo; echo out; echo more; echo '{store}' >&2; exit 2");
        assert_eq!(failed(&both), "chela exit status: 2: out");
        let lines = "printf '\\n\\n one\\ntwo\\n' >&2; exit 1";
        assert_eq!(failed(lines), "chela exit status: 1: one");
        let hostile = "printf 'a\\033[31mb\\007\\rrun chela tasks approve 9?\\n' >&2; exit 1";
        assert_eq!(failed(hostile), "chela exit status: 1: a[31mb");
        let killed = sh(&format!("echo '{store}' >&2; kill -9 $$"), quick)
            .0
            .unwrap_err();
        assert!(killed.starts_with("chela signal: 9") && killed.ends_with(&format!(": {store}")));
        // Success is what it was, whatever went to the error output.
        assert_eq!(
            sh(&format!("echo '{store}' >&2; echo '[]'"), quick)
                .0
                .unwrap(),
            "[]\n"
        );
        // Megabytes of error output neither block the chela that writes them nor are kept:
        // it ends by itself, long before the limit, and only the first `ERR` bytes are looked at.
        assert_eq!(ERR, 4096);
        let much = "head -c 8388608 /dev/zero | tr '\\0' 'e' >&2";
        let (got, took) = sh(&format!("{much}; echo '[]'"), quick);
        assert_eq!(got.unwrap(), "[]\n");
        assert!(took < Duration::from_secs(10), "{took:?}");
        let (got, took) = sh(&format!("{much}; exit 1"), quick);
        // #561: a line cut by the bound is never looked at, so here there is no line with text.
        assert_eq!(got.unwrap_err(), "chela exit status: 1");
        assert!(took < Duration::from_secs(10), "{took:?}");
        // A line that starts after the first `ERR` bytes is not looked at.
        let late = "head -c 4096 /dev/zero | tr '\\0' '\\n' >&2; echo late >&2; exit 1";
        assert_eq!(failed(late), "chela exit status: 1");
        // #561: a line whose break is byte `ERR` is whole and kept; one byte later it may be cut.
        let last = "head -c 4091 /dev/zero | tr '\\0' '\\n' >&2; echo late >&2; exit 1";
        assert_eq!(failed(last), "chela exit status: 1: late");
        let last = "head -c 4092 /dev/zero | tr '\\0' '\\n' >&2; echo late >&2; exit 1";
        assert_eq!(failed(last), "chela exit status: 1");
        // The limits of the read are the old ones: too much printed, or too long, says so only.
        let (got, took) = sh(&format!("{much}; head -c 1001 /dev/zero; exit 1"), quick);
        assert_eq!(got.unwrap_err(), "too much output");
        assert!(took < Duration::from_secs(10), "{took:?}");
        let (dir, _) = fake("why", "");
        let pid = dir.join("pid");
        let short = (1000, Duration::from_millis(300));
        let (got, took) = sh(
            &format!("echo $$ > '{}'; exec yes >&2", pid.display()),
            short,
        );
        assert_eq!(got.unwrap_err(), "timed out");
        assert!(
            took >= short.1 && took < Duration::from_secs(4) && !alive(&pid),
            "{took:?}"
        );
        // A helper that keeps the error output open costs a failure one second, not the limit,
        // and the reason: the failure is then the text it was before.
        let (got, took) = sh("sleep 5 >/dev/null & echo held >&2; exit 1", quick);
        assert_eq!(got.unwrap_err(), "chela exit status: 1");
        assert!(
            took >= Duration::from_secs(1) && took < Duration::from_secs(4),
            "{took:?}"
        );
    }

    /// #561: a key that the bound of the error output cuts is never shown in part, at every
    /// split of it across byte `ERR`; a whole line before the bound and what chela printed still are.
    #[cfg(unix)]
    #[test]
    fn a_key_cut_by_the_error_bound_is_never_shown_in_part() {
        let quick = (1000, Duration::from_secs(20));
        let failed = |script: &str| sh(script, quick).0.unwrap_err();
        let body = "Q7wZ3kR9mX2pL5vN8tY4hB6cJ1fD0gS";
        let keys = [
            format!("sk-{body}"),
            format!("sk-ant-api03-{body}"),
            format!("ghp_{body}abcde"),
            format!("github_pat_{body}"),
            format!("glpat-{body}"),
            format!("xoxb-1234567890-{body}"),
            format!("Bearer {body}"),
        ];
        let pads = |n: usize, end: &str| format!("head -c {n} /dev/zero | tr '\\0' '{end}' >&2");
        let pad = |n: usize| pads(n, "\\n");
        for (key, end) in keys.iter().flat_map(|key| [(key, "\\n"), (key, "\\r")]) {
            for k in 1..=key.len() {
                let at = 4096 - k; // the key's first `k` bytes are kept, the rest is past the bound
                let script = format!("{}; printf '%s\\n' '{key}' >&2; exit 1", pads(at, end));
                assert_eq!(
                    failed(&script),
                    "chela exit status: 1",
                    "{key} at {k} {end}"
                );
            }
        }
        // Below the bound nothing is dropped; a line ended by CR alone at the bound is whole.
        let late = format!("{}; printf late >&2; exit 1", pad(4091));
        assert_eq!(failed(&late), "chela exit status: 1: late");
        let whole = format!("{}; printf 'whole\\rmore' >&2; exit 1", pad(4090));
        assert_eq!(failed(&whole), "chela exit status: 1: whole");
        let script = |head: &str| {
            let key = &keys[2];
            let early = format!("echo early >&2; {}", pad(4096 - 6 - 10));
            format!("{head}{early}; printf '%s\\n' '{key}' >&2; exit 1")
        };
        assert_eq!(failed(&script("")), "chela exit status: 1: early");
        assert_eq!(failed(&script("echo out; ")), "chela exit status: 1: out");
        let much = "head -c 8388608 /dev/zero | tr '\\0' 'e' >&2";
        assert_eq!(
            failed(&format!("echo out; {much}; exit 1")),
            "chela exit status: 1: out"
        );
        // What chela printed without a line end never joins its error output.
        let glued = "printf out; echo ' glued' >&2; exit 1";
        assert_eq!(failed(glued), "chela exit status: 1: out");
    }

    /// #561 (pins asked by the reviews of #527): the mask is made before the cut at 200
    /// characters; only a failed exit waits for the error output.
    #[cfg(unix)]
    #[test]
    fn the_mask_comes_before_the_cut_and_only_a_failure_waits() {
        let key = format!("ghp_{}", "A".repeat(36));
        let line = format!("{} {key}", "x".repeat(190));
        let why = reason(line.as_bytes());
        assert_eq!(why, format!(": {} [REDACTED", "x".repeat(190)));
        let held = "sleep 5 >/dev/null & ";
        let quick = (1000, Duration::from_secs(20));
        let short = (1000, Duration::from_millis(200));
        let pins = [
            ("echo '[]'", quick, Ok("[]\n"), 900),
            (
                "head -c 1001 /dev/zero; exit 1",
                quick,
                Err("too much output"),
                900,
            ),
            ("exec sleep 5", short, Err("timed out"), 1100),
        ];
        // The best of 3 tries: a loaded runner may stall one of them, the 1 s wait stalls all.
        for (script, max, want, limit) in pins {
            let tries = (0..3).map(|_| {
                let (got, took) = sh(&format!("{held}{script}"), max);
                assert_eq!(got.as_deref().map_err(String::as_str), want, "{script}");
                took
            });
            let best = tries.min().expect("3 tries");
            assert!(best < Duration::from_millis(limit), "{script}: {best:?}");
        }
    }

    /// #527: the row of a failed action and the answer of a failed read end in chela's own
    /// line; a failed approve still ends in what to do next.
    #[cfg(unix)]
    #[test]
    fn a_failed_action_and_a_failed_read_say_why() {
        let script = r#"[ "$2" = list ] && { echo 'chela tasks: no session store' >&2; exit 1; }
echo "chela tasks: the request changed; read it again with chela tasks show $3" >&2; exit 1"#;
        let (_dir, bin) = fake("why-act", script);
        let mut reads = reads_of(bin, None);
        named(&mut reads, "4", None);
        assert_eq!(reads.act(0, "4"), Some(()));
        let row = acted(&mut reads);
        let changed = "chela tasks: the request changed; read it again with chela tasks show 4";
        assert_eq!(
            row,
            format!("ran chela tasks approve 4 --expect-request {D} --expect-point dispatch: failed, chela exit status: 1: {changed}{AGAIN}")
        );
        assert_eq!(reads.act(1, "4"), Some(()));
        let row = acted(&mut reads);
        assert_eq!(
            row,
            format!("ran chela tasks deny 4 --reason denied from the terminal UI: failed, chela exit status: 1: {changed}")
        );
        wait(&mut reads);
        let got = reads.tabs[0].got.as_ref().expect("an answer");
        let why = "chela exit status: 1: chela tasks: no session store";
        assert_eq!(got.1.as_ref().unwrap_err(), why);
    }

    /// A quit while an action is in flight: dropping the reads kills its chela and returns.
    #[cfg(unix)]
    #[test]
    fn dropping_the_reads_stops_the_action_in_flight() {
        let (dir, bin) = fake("act-drop", r#"echo $$ > "$0.pid"; exec sleep 30"#);
        let mut reads = reads_of(bin, None);
        assert_eq!(reads.act(5, "docs"), Some(()));
        let pid = dir.join("chela.pid");
        let end = Instant::now() + Duration::from_secs(10);
        while !pid.exists() || std::fs::read_to_string(&pid).unwrap().is_empty() {
            assert!(Instant::now() < end, "the fake chela never started");
            std::thread::sleep(POLL);
        }
        assert!(alive(&pid));
        // The thread of the action holds the other handle of the stop flag until it ends.
        let (at, stop) = (Instant::now(), reads.stop.clone());
        drop(reads);
        assert!(at.elapsed() < Duration::from_secs(2), "{:?}", at.elapsed());
        assert_eq!(Arc::strong_count(&stop), 1, "quit waited for the thread");
        assert!(!alive(&pid), "the chela of the action was killed");
    }

    /// #527: the `gate_request` chela prints for an irreversible request that can be approved.
    pub(crate) fn irreversible(command: &str) -> String {
        let command = serde_json::to_string(command).unwrap();
        format!(
            r#"{{"point":"irreversible","dispatch_id":"{D}","reason":"pushes need a person","by":"gate-1",
            "repeat":false,"tool":"bash","action":"git_push","command":{command},"approvable":true,
            "command_sha256":"{SHA}"}}"#
        )
    }

    fn gate(point: &str) -> String {
        format!(
            r#"{{"point":"{point}","dispatch_id":"{D}","reason":"needs a person","by":"gate-1","repeat":false}}"#
        )
    }

    /// #527, section 4: a request chela prints is read whole: one row with the point, who asked
    /// and why; for an irreversible one a second row with the action and the command; and the
    /// dispatch id, with the digest only for an irreversible one, exactly as printed.
    #[test]
    fn the_request_of_a_blocked_task_is_read_from_what_show_prints() {
        let _g = crate::events::display_test_lock();
        for point in ["dispatch", "accept"] {
            let got = request("4", &show("4", &gate(point))).unwrap();
            let row = format!("approve #4? {point} request, asked by gate-1: needs a person");
            let pin = (D.to_string(), None, point.to_string());
            assert_eq!(got, (vec![row], pin), "{point}");
        }
        let got = request("12", &show("12", &irreversible("git push origin topic"))).unwrap();
        let rows = [
            "approve #12? irreversible request, asked by gate-1: pushes need a person",
            "  git_push: git push origin topic",
        ];
        assert_eq!(got.0, rows);
        let pin = (
            D.to_string(),
            Some(SHA.to_string()),
            "irreversible".to_string(),
        );
        assert_eq!(got.1, pin);
        // #547: the command is shown blank for blank, each run of blanks but a lone inner one named:
        // the digest that `y` names covers every one, and no padding is left to read as text.
        let got = request("4", &show("4", &irreversible(" a  b   c d "))).unwrap();
        assert_eq!(
            got.0[1],
            "  git_push: ⟨U+0020⟩a⟨U+0020×2⟩b⟨U+0020×3⟩c d⟨U+0020⟩"
        );
        let got = request("4", &show("4", &irreversible("   "))).unwrap();
        assert_eq!(got.0[1], "  git_push: ⟨U+0020×3⟩");
        // #547: an action cannot end its name early (`:`) nor, in ASCII, look like a next row (`+`).
        let odd = irreversible("true").replace("git_push", "git_push: rm -rf /");
        let got = request("4", &show("4", &odd)).unwrap();
        assert_eq!(got.0[1], "  git_push⟨U+003A⟩ rm -rf /: true");
        crate::events::set_ascii(true);
        let odd = irreversible("true").replace("git_push", "+ x");
        let got = request("4", &show("4", &odd)).unwrap();
        crate::events::set_ascii(false);
        assert_eq!(got.0[1], "  <U+002B> x: true");
        // Any action draws the approval row, never "could not read the request": empty, blank, and
        // led by a char of more than one byte, a `:` or a `+`.
        for ascii in [false, true] {
            crate::events::set_ascii(ascii);
            for action in ["", "   ", "ข้อมูล x", "é", ":x", "+x", "+"] {
                let odd = irreversible("true").replace("git_push", action);
                let got = request("4", &show("4", &odd));
                let rows = got
                    .unwrap_or_else(|why| panic!("{action:?} ascii {ascii}: {why}"))
                    .0;
                assert!(
                    rows[1].starts_with("  ") && rows[1].ends_with(": true"),
                    "{rows:?}"
                );
            }
        }
        crate::events::set_ascii(false);
        // No gate named: said so, the request is still whole.
        let none = gate("accept").replace(r#""gate-1""#, "null");
        let got = request("4", &show("4", &none)).unwrap();
        assert_eq!(
            got.0,
            ["approve #4? accept request, asked by no gate: needs a person"]
        );
        // Fields the panel does not know are ignored; the digest of a dispatch request is not taken.
        let more = gate("dispatch").replace('}', &format!(r#","command_sha256":"{SHA}","x":1}}"#));
        assert_eq!(
            request("4", &show("4", &more)).unwrap().1,
            (D.to_string(), None, "dispatch".to_string())
        );
    }

    /// #527: a task that waits on no gate request says so; an answer about another task, and
    /// anything that is not what chela prints, is "could not read the request": no rows, no words.
    #[test]
    fn anything_but_a_whole_request_is_not_read() {
        let _g = crate::events::display_test_lock();
        let free = r#"{"task":{"id":4,"status":"queued"},"events":[]}"#;
        assert_eq!(
            request("4", free),
            Err("not blocked on a gate request".into())
        );
        let null = show("4", "null");
        assert_eq!(
            request("4", &null),
            Err("not blocked on a gate request".into())
        );
        let unread = Err("could not read the request".to_string());
        // Another task, or no task: never "not blocked", and never a request.
        for id in ["5", "44", "", "4.0", "-4", "x", "\"4\""] {
            assert_eq!(request(id, free), unread, "{id:?}");
            assert_eq!(request(id, &show("4", &gate("dispatch"))), unread, "{id:?}");
        }
        for text in [
            "",
            "not json",
            "[]",
            "4",
            "{}",
            r#"{"gate_request":{}}"#,
            "{\"task\":",
        ] {
            assert_eq!(request("4", text), unread, "{text:?}");
        }
        let whole = gate("dispatch");
        let (up, short, long) = (D.to_uppercase(), &D[1..], format!("{D}0"));
        let hidden = format!("{}\u{200b}", &D[1..]);
        let mut bad = vec![
            whole.replace("\"needs a person\"", "[\"needs a person\"]"),
            whole.replace("\"reason\"", "\"reasons\""),
            whole.replace("\"gate-1\"", "7"),
            whole.replace("\"gate-1\"", "[\"gate-1\"]"),
            whole.replace("false", "\"false\""),
            whole.replace("false", "0"),
            whole.replace("false", "null"),
            whole.replace("\"repeat\"", "\"repeats\""),
            "[]".to_string(),
            "\"dispatch\"".to_string(),
            "7".to_string(),
        ];
        for id in [
            up.as_str(),
            short,
            long.as_str(),
            hidden.as_str(),
            "",
            &"g".repeat(32),
        ] {
            bad.push(whole.replace(D, id));
        }
        bad.push(whole.replace(&format!("\"{D}\""), "7"));
        let whole = irreversible("git push");
        let (up, short, long) = (SHA.to_uppercase(), &SHA[1..], format!("{SHA}0"));
        for sha in [up.as_str(), short, long.as_str(), "", &"g".repeat(64)] {
            bad.push(whole.replace(SHA, sha));
        }
        bad.extend([
            whole.replace(&format!("\"{SHA}\""), "null"),
            whole.replace("\"command_sha256\"", "\"sha\""),
            whole.replace("\"git_push\"", "null"),
            whole.replace("\"action\"", "\"actions\""),
            whole.replace("\"git push\"", "null"),
            whole.replace("\"git push\"", "[\"git push\"]"),
            whole.replace("\"command\"", "\"commands\""),
            whole.replace("true", "\"true\""),
            whole.replace("true", "null"),
            whole.replace("\"approvable\"", "\"approvables\""),
            // Not approvable, with no reason given.
            whole.replace("true", "false"),
        ]);
        for gate in &bad {
            assert_eq!(request("4", &show("4", gate)), unread, "{gate}");
        }
    }

    /// #606: approve names the gate point of the request that was read, so `chela` can tell that
    /// the task now waits at another one; the point is checked as the CLI checks it, and a request
    /// with no point of the three says so and gives nothing to run.
    #[test]
    fn approve_passes_the_gate_point_that_was_read() {
        let _g = crate::events::display_test_lock();
        let irreversible = irreversible("git push");
        for (point, gate) in [
            ("dispatch", gate("dispatch")),
            ("accept", gate("accept")),
            ("irreversible", irreversible),
        ] {
            let mut reads = Reads::default();
            let read = request("4", &show("4", &gate));
            reads.asked = Some(("4".into(), Instant::now(), Some(read)));
            let argv = reads.words(0, "4").unwrap();
            // A digest is refused by `chela` at any point but irreversible, so it names that one.
            let want = match point {
                "irreversible" => ["--expect-sha", SHA],
                point => ["--expect-point", point],
            };
            assert_eq!(argv[5..], want, "{argv:?}");
        }
        let whole = gate("dispatch");
        for bad in [
            whole.replace("\"dispatch\"", "\"other\""),
            whole.replace("\"dispatch\"", "\"Dispatch\""),
            whole.replace("\"dispatch\"", "\"accept \""),
            whole.replace("\"dispatch\"", "\"\""),
            whole.replace("\"dispatch\"", "7"),
            whole.replace("\"dispatch\"", "null"),
            whole.replace("\"point\"", "\"points\""),
        ] {
            let why = request("4", &show("4", &bad)).unwrap_err();
            assert_eq!(
                why, "could not read the request: its gate point is not dispatch, accept or irreversible",
                "{bad}"
            );
        }
        // The argv itself takes no point but the three, however it was asked for.
        let other = ("a".repeat(32), None, "other".to_string());
        assert_eq!(pin(&other), None);
    }

    /// What this change parses, on a small stack: deep, short and random UTF-8 answers.
    #[test]
    fn no_answer_panics_the_list_or_the_request_reader() {
        let run = || {
            let pieces = [
                "{",
                "}",
                "[",
                "]",
                ":",
                ",",
                "\"",
                "\\",
                "null",
                "0",
                "-1e9",
                "batch_id",
                "point",
                "dispatch",
                "gate",
                "digest",
                "id",
                "ก\u{e33}",
                "\u{1f9d1}",
                "\u{202e}",
                " ",
            ];
            let mut seed = 1u64;
            let mut texts = vec![
                String::new(),
                "[".repeat(100_000),
                "{\"a\":".repeat(100_000),
            ];
            for n in 0..2_000 {
                let mut text = String::new();
                for _ in 0..n % 61 {
                    seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                    text += pieces[(seed >> 33) as usize % pieces.len()];
                }
                let row = |id: u64| {
                    let batch = format!("{}{text}{id}", "b".repeat(64));
                    serde_json::json!({"id": id, "batch_id": batch, "status": text, "attempt": 1,
                        "max_attempts": 2, "point": text, "gate": {"point": text, "digest": text}})
                };
                texts.push(serde_json::json!([row(1), row(2)]).to_string());
                texts.push(text);
            }
            for text in &texts {
                let _ = (parse(0, text), parse(1, text), request("1", text));
            }
        };
        // A debug build on Windows needs more for the same depth; the readers have 2 MiB.
        // On macOS a debug build of the whole workspace enables serde_json's `raw_value`
        // feature, and its deeper frames overflow this small stack too (chela#545).
        let kib = if cfg!(windows) || cfg!(all(target_os = "macos", debug_assertions)) {
            1024
        } else {
            256
        };
        let thread = std::thread::Builder::new().stack_size(kib * 1024);
        thread.spawn(run).unwrap().join().unwrap();
    }

    /// #619: batches that are not the same and draw the same cell are told apart by a mark in
    /// front of it, within the 64 characters; a batch that draws alone has none.
    #[test]
    fn batches_that_draw_the_same_cell_are_marked_apart() {
        let _g = crate::events::display_test_lock();
        let task = |id: u32, batch: &str| {
            format!(
                r#"{{"id":{id},"status":"queued","attempt":0,"max_attempts":1,"batch_id":{batch}}}"#
            )
        };
        let same = "p".repeat(64);
        let (a, b) = (format!("\"{same}A\""), format!("\"{same}B\""));
        let list = [
            task(5, &a),
            task(4, &b),
            task(3, "\"short\""),
            task(2, &a),
            task(1, "null"),
            task(6, "\"no batch\""),
        ];
        let rows = parse(0, &format!("[{}]", list.join(","))).unwrap();
        let cells: Vec<_> = rows.iter().map(|row| (&*row[0], &*row[3])).collect();
        let one = format!("[1] {}", "p".repeat(60));
        let two = format!("[2] {}", "p".repeat(60));
        let want = [
            ("#5", &*one),
            ("#2", &*one),
            ("#4", &*two),
            ("#3", "short"),
            ("#1", "no batch"),
            ("#6", "no batch"),
        ];
        assert_eq!(cells, want);
    }

    /// #595: every locale name of the child's allow-list, written out here, passes by name.
    #[test]
    fn every_locale_name_passes_to_the_child() {
        let locale = [
            "LANG",
            "LANGUAGE",
            "LC_ALL",
            "LC_ADDRESS",
            "LC_COLLATE",
            "LC_CTYPE",
            "LC_IDENTIFICATION",
            "LC_MEASUREMENT",
            "LC_MESSAGES",
            "LC_MONETARY",
            "LC_NAME",
            "LC_NUMERIC",
            "LC_PAPER",
            "LC_TELEPHONE",
            "LC_TIME",
        ];
        let vars = locale.iter().chain(&["LC_GITHUB_TOKEN", "LANG_TOKEN"]);
        let got = child_env(vars.map(|name| (name.into(), "x".into())));
        let got: Vec<_> = got.iter().map(|var| var.0.to_str().unwrap()).collect();
        assert_eq!(got, locale);
    }

    /// #527: a request chela itself would not approve, and one that needs `--repeat`, give the
    /// one row that says so and nothing to approve with. Not approvable is said first.
    #[test]
    fn a_request_that_cannot_be_approved_from_here_says_why() {
        let _g = crate::events::display_test_lock();
        let repeats = Err("repeat request: approve it from a shell with --repeat".to_string());
        for gate in [gate("dispatch"), gate("accept"), irreversible("git push")] {
            let gate = gate.replace("\"repeat\":false", "\"repeat\":true");
            assert_eq!(request("4", &show("4", &gate)), repeats, "{gate}");
        }
        let no = irreversible("git push \u{e9}").replace("true", "false");
        let no = no.replace(
            &format!("\"command_sha256\":\"{SHA}\""),
            r#""unapprovable_reason":"non-ascii\u001b[2K command""#,
        );
        let said = Err("not approvable: non-ascii⟨U+001B⟩[2K command".to_string());
        assert_eq!(request("4", &show("4", &no)), said);
        let both = no.replace("\"repeat\":false", "\"repeat\":true");
        assert_eq!(request("4", &show("4", &both)), said);
    }

    /// #527, section 23: the reason, the gate, the action and the command are text of a rule file
    /// or of a worker. Every character of them is drawn as itself or named; none is passed on raw.
    #[test]
    fn hostile_request_text_is_shown_cleaned_and_whole() {
        let _g = crate::events::display_test_lock();
        let marks = [
            '\u{1b}',
            '\u{0}',
            '\u{7}',
            '\n',
            '\r',
            '\t',
            '\u{200b}',
            '\u{200d}',
            '\u{202e}',
            '\u{2066}',
            '\u{ad}',
            '\u{e0041}',
            '\u{600}',
            '\u{605}',
            '\u{a0}',
            '\u{3000}',
            '\u{feff}',
            '\u{9c}',
            '▸',
            '⟨',
            '│',
        ];
        for mark in marks {
            let bad = format!("a{mark}b");
            let quoted = serde_json::to_string(&bad).unwrap();
            let gate = irreversible(&bad)
                .replace("\"pushes need a person\"", &quoted)
                .replace("\"gate-1\"", &quoted)
                .replace("\"git_push\"", &quoted);
            let (rows, pin) = request("4", &show("4", &gate)).unwrap();
            let clean = field_display(&bad);
            let named = clean.contains(&format!("{:04X}", mark as u32));
            assert!(!clean.contains(&bad) && named, "{clean}");
            let first = format!("approve #4? irreversible request, asked by {clean}: {clean}");
            assert_eq!(rows, [first, format!("  {clean}: {clean}")], "{mark:?}");
            let sha = Some(SHA.to_string());
            assert_eq!(pin, (D.to_string(), sha, "irreversible".to_string()));
        }
        // The longest command chela keeps, 512 bytes, is all there.
        let long = "x".repeat(512);
        let (rows, _) = request("4", &show("4", &irreversible(&long))).unwrap();
        assert_eq!(rows[1], format!("  git_push: {long}"));
    }

    fn asked_with(id: &str, pin: (&str, Option<&str>)) -> Reads {
        let mut reads = Reads::default();
        let point = ["dispatch", "irreversible"][usize::from(pin.1.is_some())];
        let pin = (
            pin.0.to_string(),
            pin.1.map(str::to_string),
            point.to_string(),
        );
        reads.asked = Some((id.into(), Instant::now(), Some(Ok((vec![], pin)))));
        reads
    }

    /// #527, section 4: the argv of approve is the fixed words, the id, and the words that name
    /// the request that was read for that id; with no such request, one of another id, one
    /// that was refused or a value that is not what chela prints, there is no argv at all:
    /// never an approve that names nothing. The other five actions are as `argv` gives them.
    #[test]
    fn the_argv_of_approve_names_the_request_that_was_read_or_there_is_none() {
        let reads = asked_with("4", (D, None));
        let want = [
            "tasks",
            "approve",
            "4",
            "--expect-request",
            D,
            "--expect-point",
            "dispatch",
        ];
        assert_eq!(reads.words(0, "4").unwrap(), want);
        let reads = asked_with("4", (D, Some(SHA)));
        let want = [
            "tasks",
            "approve",
            "4",
            "--expect-request",
            D,
            "--expect-sha",
            SHA,
        ];
        assert_eq!(reads.words(0, "4").unwrap(), want);
        for at in 1..6 {
            for id in ["4", "5", "docs"] {
                assert_eq!(reads.words(at, id), argv(at, id), "{at} {id}");
                assert_eq!(Reads::default().words(at, id), argv(at, id), "{at} {id}");
            }
        }
        // Another id, an unsafe one, an action that is none.
        for id in ["5", "44", "", "-4", "4 "] {
            assert_eq!(reads.words(0, id), None, "{id:?}");
        }
        assert_eq!(reads.words(6, "4"), None);
        // A request read for `44` is not the request of `4` (nor the other way, above).
        assert_eq!(asked_with("44", (D, None)).words(0, "4"), None);
        assert!(asked_with("44", (D, None)).words(0, "44").is_some());
        // Nothing read, a read in flight, a refusal.
        let mut none = Reads::default();
        assert_eq!(none.words(0, "4"), None);
        none.asked = Some(("4".into(), Instant::now(), None));
        assert_eq!(none.words(0, "4"), None);
        none.asked = Some(("4".into(), Instant::now(), Some(Err("no".into()))));
        assert_eq!(none.words(0, "4"), None);
        assert_eq!(none.act(0, "4"), None, "and nothing is started");
        // The values are checked again where the argv is made.
        let (up, flag) = (D.to_uppercase(), "--all-cwd");
        let bad_ids = [up.as_str(), &D[1..], "", flag, "--repeat", &"g".repeat(32)];
        for id in bad_ids {
            assert_eq!(asked_with("4", (id, None)).words(0, "4"), None, "{id:?}");
            assert_eq!(
                asked_with("4", (id, Some(SHA))).words(0, "4"),
                None,
                "{id:?}"
            );
        }
        let up = SHA.to_uppercase();
        for sha in [up.as_str(), &SHA[1..], "", D, "--repeat", &"g".repeat(64)] {
            assert_eq!(
                asked_with("4", (D, Some(sha))).words(0, "4"),
                None,
                "{sha:?}"
            );
        }
        // Whatever was read, the panel never passes these.
        for reads in [asked_with("4", (D, None)), asked_with("4", (D, Some(SHA)))] {
            let argv = reads.words(0, "4").unwrap();
            assert!(!argv.contains(&"--repeat") && !argv.contains(&"--all-cwd"));
        }
    }

    /// #527: the read of a request runs the chela of the start with `tasks show <id> --json` in
    /// the work folder, one at a time, and only for an id that is a plain word; its answer
    /// comes with `poll`, and a chela that fails or prints something else is "could not read".
    #[cfg(unix)]
    #[test]
    fn the_request_is_read_with_show_one_at_a_time_in_the_work_folder() {
        let _g = crate::events::display_test_lock();
        let (dir, bin) = fake("ask", NOTES);
        let go = |on: bool| match on {
            true => std::fs::write(dir.join("chela.go.show"), "").unwrap(),
            false => std::fs::remove_file(dir.join("chela.go.show")).unwrap(),
        };
        std::fs::write(dir.join("chela.out"), show("4", &gate("dispatch"))).unwrap();
        let sub = dir.join("sub");
        std::fs::create_dir(&sub).unwrap();
        let mut reads = reads_of(bin, Some(sub.clone()));
        for id in UNSAFE {
            assert_eq!(reads.ask(id), None, "{id:?}");
        }
        assert!(reads.asking.is_none() && reads.asked.is_none());
        assert_eq!(reads.ask("4"), Some(()));
        assert_eq!(reads.ask("4"), None, "one in flight");
        assert_eq!(reads.ask("5"), None, "one in flight");
        assert_eq!(reads.poll(), None);
        let asked = reads.asked.as_ref().expect("asked");
        assert!(asked.0 == "4" && asked.2.is_none(), "no answer yet");
        assert_eq!(reads.words(0, "4"), None, "and no argv before it");
        let since = asked.1;
        go(true);
        let landed = |reads: &mut Reads| {
            let end = Instant::now() + Duration::from_secs(20);
            while reads.asking.is_some() {
                assert!(Instant::now() < end, "the read never ended");
                std::thread::sleep(POLL);
                assert_eq!(reads.poll(), None);
            }
            reads.asked.clone().expect("asked")
        };
        let (id, at, got) = landed(&mut reads);
        let row = "approve #4? dispatch request, asked by gate-1: needs a person";
        assert_eq!(
            (id.as_str(), got),
            (
                "4",
                Some(Ok((
                    vec![row.to_string()],
                    (D.to_string(), None, "dispatch".to_string()),
                )))
            )
        );
        assert!(at > since, "the time is the time of the answer");
        let want = format!("{}[tasks][show][4][--json]", sub.display());
        assert_eq!(
            log(&dir),
            [want],
            "one run, four arguments, in the work folder"
        );
        assert!(
            reads.tabs.iter().all(|tab| tab.reading.is_none()),
            "no list is read for it"
        );
        // Asked again: the answer before is forgotten at once, and the task is read again.
        go(false);
        assert_eq!(reads.ask("4"), Some(()));
        assert!(reads.asked.as_ref().unwrap().2.is_none());
        go(true);
        assert!(landed(&mut reads).2.is_some_and(|got| got.is_ok()));
        assert_eq!(log(&dir).len(), 2);
        // A chela that fails, prints another task, or prints too much: not read.
        let unread = Some(Err("could not read the request".to_string()));
        let much = vec![b' '; LIMITS.0 + 1];
        let other = show("5", &gate("dispatch"));
        for (out, exit) in [
            (show("4", &gate("dispatch")).as_bytes(), "1"),
            (other.as_bytes(), "0"),
            (&much[..], "0"),
            (b"", "0"),
        ] {
            std::fs::write(dir.join("chela.out"), out).unwrap();
            std::fs::write(dir.join("chela.exit"), exit).unwrap();
            assert_eq!(reads.ask("4"), Some(()));
            assert_eq!(landed(&mut reads).2, unread, "exit {exit}");
        }
        // No chela: not read, and nothing is searched for.
        let mut none = reads_of("/nonexistent/chela-527", None);
        for bin in ["/nonexistent/chela-527", "", "sh", "./sh"] {
            none.bin = bin.into();
            assert_eq!(none.ask("4"), Some(()));
            assert_eq!(landed(&mut none).2, unread, "{bin:?}");
        }
    }

    /// #527: quitting stops the read of a request that is in flight, and its chela.
    #[cfg(unix)]
    #[test]
    fn dropping_the_reads_stops_the_request_read_in_flight() {
        let (dir, bin) = fake("ask-drop", r#"echo $$ > "$0.pid"; exec sleep 30"#);
        let mut reads = reads_of(bin, None);
        assert_eq!(reads.ask("4"), Some(()));
        let pid = dir.join("chela.pid");
        let end = Instant::now() + Duration::from_secs(10);
        while !pid.exists() || std::fs::read_to_string(&pid).unwrap().is_empty() {
            assert!(Instant::now() < end, "the fake chela never started");
            std::thread::sleep(POLL);
        }
        assert!(alive(&pid));
        let (at, stop) = (Instant::now(), reads.stop.clone());
        drop(reads);
        assert!(at.elapsed() < Duration::from_secs(2), "{:?}", at.elapsed());
        assert_eq!(Arc::strong_count(&stop), 1, "quit waited for the thread");
        assert!(!alive(&pid), "the chela of the read was killed");
    }

    /// #527, T-4: a row carries the whole reason of its task, though the cell that is drawn is cut
    /// at 64 characters: two blocks that differ only past the cut are two different rows.
    #[test]
    fn a_block_that_changed_past_the_cut_changes_the_row() {
        let task = |d: &str| {
            let why = format!("awaiting_approval:gate:irreversible:{d}");
            let row = format!(
                r#"[{{"id":4,"status":"blocked","attempt":1,"max_attempts":3,"reason":"{why}"}}]"#
            );
            (parse(0, &row).unwrap().remove(0), why)
        };
        let other = format!("{}0", &D[..31]);
        let ((a, why), (b, _)) = (task(D), task(&other));
        assert_eq!(a[..6], b[..6], "what is drawn is the same");
        assert_eq!(a[5].chars().count(), 64);
        assert_eq!((a[6].as_str(), a[7].as_str()), (why.as_str(), "4"));
        assert_ne!(a, b);
    }

    /// #547: `reason: null` says none was given; the key missing is still not a request. The action
    /// has no blank drawn, and a reason that quotes the footer or pads itself is one plain row.
    #[test]
    fn a_null_reason_is_said_and_an_action_or_a_refusal_is_one_plain_row() {
        let _g = crate::events::display_test_lock();
        let null = gate("dispatch").replace("\"needs a person\"", "null");
        let got = request("4", &show("4", &null)).unwrap();
        assert_eq!(
            got.0,
            ["approve #4? dispatch request, asked by gate-1: no reason given"]
        );
        // A blank reason is as none.
        for blank in ["\"\"", "\"   \""] {
            let blank = gate("dispatch").replace("\"needs a person\"", blank);
            assert_eq!(
                request("4", &show("4", &blank)).unwrap().0,
                got.0,
                "{blank}"
            );
        }
        let gone = null.replace("\"reason\":null,", "");
        assert_eq!(request("4", &show("4", &gone)), Err(UNREAD.into()));
        let padded = irreversible("git push").replace("git_push", "  git \\t  push  ");
        let got = request("4", &show("4", &padded)).unwrap();
        assert_eq!(got.0[1], "  git ⟨U+0009⟩ push: git push");
        let no = irreversible("git push").replace("true", "false");
        let with = |reason: &str| {
            let reason = format!(
                "\"unapprovable_reason\":{}",
                serde_json::to_string(reason).unwrap()
            );
            let no = no.replace(&format!("\"command_sha256\":\"{SHA}\""), &reason);
            request("4", &show("4", &no))
        };
        let said = |why: &str| Err(format!("not approvable: {why}"));
        assert_eq!(with("a   b  c "), said("a b c"));
        for quote in [crate::Y_RUNS, "Y   RUNS it", "see: y runs"] {
            let row = with(&format!("no. {quote}")).unwrap_err();
            assert_eq!(
                row, "not approvable: the reason cannot be shown here",
                "{quote}"
            );
        }
        let null = no.replace(
            &format!("\"command_sha256\":\"{SHA}\""),
            "\"unapprovable_reason\":null",
        );
        assert_eq!(request("4", &show("4", &null)), said("no reason given"));
        assert_eq!(with(" \t "), said("no reason given"));
    }

    /// #545 (521-1, 13, 15): the refusals of `locate` each have their own text; a hard link to the
    /// file is refused, and so is a name that ends in a separator, as a path to no file.
    #[cfg(unix)]
    #[test]
    fn a_chela_that_is_refused_says_why() {
        let name = "chela-545";
        let [(work, _), (out, _)] = ["wk", "ot"].map(|tag| fake(tag, ""));
        let (inner, outer) = (work.join(name), out.join(name));
        exec_support::write_executable(&inner, LIST);
        exec_support::write_executable(&outer, LIST);
        let path = || Some(OsString::from(out.to_str().unwrap()));
        let at = [work.as_path(), Path::new("")];
        assert_eq!(locate(name, path(), at), Ok(outer.clone()));
        let given = outer.to_str().unwrap();
        assert_eq!(
            locate(given, None, [&work, Path::new("")]),
            Ok(outer.clone())
        );
        assert_eq!(locate(inner.to_str().unwrap(), None, at), Err(UNDER));
        assert_eq!(locate(name, None, at), Err(NONE));
        assert_eq!(
            locate(name, path(), [&out, Path::new("nowhere")]),
            Err(NONE)
        );
        // A hard link from outside to a file inside is the same file: refused, with its own text.
        let link = out.join("linked");
        std::fs::hard_link(&inner, &link).unwrap();
        assert_eq!(
            locate(link.to_str().unwrap(), None, [&out, Path::new("")]),
            Err(LINKED)
        );
        // 521-15: a trailing separator is a path, not a bare name looked up on `PATH`.
        for given in [
            format!("{name}/"),
            format!("{name}//"),
            "./".to_string(),
            "bin/".to_string(),
        ] {
            assert_eq!(locate(&given, path(), at), Err(NONE), "{given}");
        }
        // The reads say it, not the generic text, also for the action and the request.
        let mut reads = Reads::default();
        reads.why = UNDER;
        reads.start(2);
        wait(&mut reads);
        assert_eq!(reads.tabs[0].got.as_ref().unwrap().1, Err(UNDER.into()));
        assert!(reads.ask("4").is_some());
        let asked = reads.asking.take().unwrap().join().unwrap();
        assert_eq!(asked, Err(UNDER.into()), "the request read says it too");
        // 521-13: a link made to the chela after start-up is seen before the next run, too.
        let mut reads = Reads::default();
        reads.at_start(name, path(), Some(work.clone()));
        assert_eq!((reads.bin.clone(), reads.blocked()), (outer.clone(), None));
        std::fs::hard_link(&outer, work.join("planted")).unwrap();
        assert_eq!(reads.blocked(), Some(LINKED));
        assert!(reads.ask("4").is_some());
        let asked = reads.asking.take().unwrap().join().unwrap();
        assert_eq!(asked, Err(LINKED.into()), "the request read says it too");
    }

    /// #545 (521-6): on Windows a name with no extension is looked up as `name.exe`.
    #[test]
    fn a_bare_name_is_looked_up_with_exe_on_windows() {
        let some = |name: &str| Some(name.to_string());
        assert_eq!(file_name("chela", true), some("chela.exe"));
        assert_eq!(file_name("sub/chela", true), some("sub/chela.exe"));
        for same in ["chela.exe", "chela.cmd", ""] {
            assert_eq!(file_name(same, true), some(same));
        }
        assert_eq!(file_name("chela", false), some("chela"));
        // 521-15: a trailing separator is a folder, seen before `.exe` (not `chela/.exe`).
        for folder in ["chela/", "bin/", "chela\\", "sub\\bin\\"] {
            assert_eq!(file_name(folder, true), None, "{folder}");
        }
        assert_eq!(file_name("chela/", false), None);
        assert_eq!(
            file_name("chela\\", false),
            some("chela\\"),
            "no separator off Windows"
        );
    }

    /// #545 (521-19, 521-20): the work folder is resolved at start-up, and a chela that is not the
    /// file found then (a folder swapped for a link, elsewhere or into the work folder) is not run.
    #[cfg(unix)]
    #[test]
    fn a_work_folder_or_a_chela_that_moved_after_start_is_not_followed() {
        let [(base, _), (other, _)] = ["mv", "mo"].map(|tag| fake(tag, ""));
        let (real, sub) = (base.join("real"), base.join("real/bin"));
        std::fs::create_dir_all(&sub).unwrap();
        let (aim, bin) = (base.join("aim"), sub.join("chela"));
        std::os::unix::fs::symlink(&real, &aim).unwrap();
        exec_support::write_executable(&bin, LIST);
        let (outer, _) = fake("mo2", "");
        let mut reads = Reads::default();
        let path = Some(OsString::from(outer.to_str().unwrap()));
        std::fs::create_dir(outer.join("bin")).unwrap();
        exec_support::write_executable(&outer.join("bin/chela"), LIST);
        let path = Some(OsString::from(outer.join("bin").to_str().unwrap())).or(path);
        reads.at_start("chela", path, Some(aim.clone()));
        // 521-19: the folder is the one the link led to, not the link.
        assert_eq!(reads.dir, Some(real.canonicalize().unwrap()));
        assert_eq!(reads.bin, outer.join("bin/chela"));
        assert_eq!(reads.blocked(), None);
        // 521-20: the folder that holds chela becomes a link to another folder, outside the work one.
        std::fs::rename(outer.join("bin"), outer.join("bin-old")).unwrap();
        std::os::unix::fs::symlink(&other, outer.join("bin")).unwrap();
        assert_eq!(reads.blocked(), Some(MOVED));
        std::fs::remove_file(outer.join("bin")).unwrap();
        std::fs::rename(outer.join("bin-old"), outer.join("bin")).unwrap();
        assert_eq!(reads.blocked(), None, "back as it was");
        // Or a link into the work folder.
        let work = reads.dir.clone().unwrap();
        std::fs::write(work.join("chela"), LIST).unwrap();
        std::fs::rename(outer.join("bin"), outer.join("bin-old")).unwrap();
        std::os::unix::fs::symlink(&work, outer.join("bin")).unwrap();
        assert_eq!(reads.blocked(), Some(MOVED));
        reads.start(2);
        wait(&mut reads);
        assert_eq!(reads.tabs[0].got.as_ref().unwrap().1, Err(MOVED.into()));
        assert!(reads.ask("4").is_some());
        assert!(
            !work.join("chela.ran").exists(),
            "the planted chela did not run"
        );
    }

    /// #545 (521-16): a child gets the names of `ENV` (the locale ones by name) and no other, whatever else the UI
    /// has: a random mix of names (seed 545), none of the secret ones passes.
    #[cfg(unix)] // the fake chela is a shell script
    #[test]
    fn a_child_of_a_read_has_only_the_names_it_needs() {
        let mut seed = 545u64;
        let mut next = move || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            seed >> 33
        };
        let secrets = [
            "TOKEN",
            "KEY",
            "SECRET",
            "PASSWORD",
            "AUTH",
            "PROXY",
            "CREDENTIALS",
        ];
        let mut vars = Vec::new();
        let mut secret_names = 0;
        for n in 0..300 {
            let word = secrets[next() as usize % secrets.len()];
            let name = format!(
                "{}{n}_{word}",
                ["ANTHROPIC_", "AWS_", "LC_", "GH_", "HTTPS_", ""][next() as usize % 6]
            );
            secret_names += 1;
            vars.push((OsString::from(name), OsString::from("canary")));
        }
        for name in [
            "PATH",
            "HOME",
            "LC_ALL",
            "LC_TIME",
            "CHELA_HOME",
            "CHELA_STORE_DIR",
            "XDG_DATA_HOME",
        ] {
            vars.push((name.into(), "kept".into()));
        }
        for name in [
            "path",
            "LCALL",
            "CHELA_TEST_SECRET",
            "LC_GITHUB_TOKEN",
            "LC_ALL_TOKEN",
            "HOMEx",
            "ANTHROPIC_API_KEY",
            "LC",
            "XDG_RUNTIME_DIR",
        ] {
            vars.push((name.into(), "canary".into()));
        }
        let kept = child_env(vars.into_iter());
        assert_eq!(secret_names, 300);
        assert!(kept.iter().all(|(_, v)| v == "kept"), "{kept:?}");
        assert_eq!(kept.len(), 7);
        // A real read gets none of what its UI has but not on the list.
        let (dir, bin) = fake("env", "env");
        let reads = reads_of(bin, Some(dir));
        let mut cmd = reads.chela(["x"].into_iter());
        cmd.stdout(Stdio::piped());
        let out = run(cmd, LIMITS, &AtomicBool::new(false)).unwrap().unwrap();
        let names: Vec<&str> = out.lines().filter_map(|l| l.split('=').next()).collect();
        assert!(names.contains(&"PATH"), "{names:?}");
        let (dir, now) = (
            std::env::var_os("CARGO_MANIFEST_DIR"),
            names.contains(&"CARGO_MANIFEST_DIR"),
        );
        assert!(dir.is_none() || !now, "{names:?}");
        assert!(
            names.iter().all(|n| ENV.contains(n)
                || *n == "PWD"
                || *n == "SHLVL"
                || *n == "_"
                || *n == "OLDPWD"),
            "{names:?}"
        );
    }
}
