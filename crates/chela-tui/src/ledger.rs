//! The work panel's Tasks and MCP tabs (#469), read-only: a key starts `chela tasks list` or
//! `chela mcp list` on a thread, bounded in time and size. Its output is untrusted text.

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

use crate::events::{cut, row_of};

/// The whole command line of each read: no text of the person or of chela is ever in it.
const ARGV: [&str; 2] = ["tasks list --json --limit 500", "mcp list --json"];
/// The most rows kept of one answer, the most bytes read of it, and how long it may take.
pub const MAX_ROWS: usize = 500;
const LIMITS: (usize, Duration) = (1024 * 1024, Duration::from_secs(5));
const POLL: Duration = Duration::from_millis(5);

/// The rows of a tab, each the cells of one task or server (id or name first), or why none.
pub type Answer = Result<Vec<Vec<String>>, String>;

/// Runs `cmd` and returns what it printed: no shell, no input, its error output dropped.
/// It is killed at a limit (`max`: bytes, time) or when `stop` is set.
pub fn run(mut cmd: Command, max: (usize, Duration), stop: &AtomicBool) -> Result<String, String> {
    cmd.stdin(Stdio::null()).stderr(Stdio::null());
    let whole = Path::new(cmd.get_program()).is_absolute(); // else nothing is searched for
    let spawned = whole.then(|| cmd.stdout(Stdio::piped()).spawn().ok());
    let mut child = spawned.flatten().ok_or("could not start chela")?;
    let pipe = child.stdout.take().expect("piped");
    let mut out = pipe.take(max.0 as u64 + 1);
    let (tx, rx) = mpsc::channel();
    let _ = Builder::new().spawn(move || {
        let mut bytes = Vec::new();
        let _ = out.read_to_end(&mut bytes);
        let _ = tx.send(bytes);
    });
    let end = Instant::now() + max.1;
    let waiting = || Instant::now() < end && !stop.load(Ordering::Relaxed);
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
    match (bytes, status) {
        (Some(_), _) if !small => Err("too much output".into()),
        (Some(bytes), Some(s)) if s.success() => Ok(String::from_utf8_lossy(&bytes).into_owned()),
        (Some(_), Some(s)) => Err(format!("chela {s}")),
        _ => Err("timed out".into()),
    }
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
        if at == 1 {
            let name = need("name").unwrap_or("(invalid name)".into());
            let (on, valid) = (word("enabled", "disabled")?, word("valid", "invalid")?);
            return Some(vec![name, need("transport")?, on, valid]);
        }
        let tries = format!("try {}/{}", need("attempt")?, need("max_attempts")?);
        let (id, batch) = (format!("#{}", need("id")?), need("batch_id"));
        let batch = batch.unwrap_or("no batch".into());
        let (key, why) = (cell("dedupe_key"), cell("reason"));
        Some(vec![id, need("status")?, tries, batch, key, why])
    };
    let rows = list.iter().take(MAX_ROWS);
    let mut rows = rows.map(|e| item(e).ok_or_else(bad)).collect::<Answer>()?;
    // The tasks of a batch are together, each batch in the order chela gave: newest first.
    rows.sort_by_key(|cells| (at == 0).then(|| cells[3].clone()));
    Ok(rows)
}

/// The chela of every read, resolved once at start-up as the session's chela is found: a
/// path as it is, a bare `name` in the folders of `path`, seen from the start folder `at[0]`.
/// Canonical, and never under the work folder `at[1]`, where the session can write: `None`.
pub fn found(name: &str, path: Option<std::ffi::OsString>, at: [&Path; 2]) -> Option<PathBuf> {
    let dirs = match Path::new(name).components().nth(1) {
        Some(_) => vec![PathBuf::new()],
        None => std::env::split_paths(&path?).collect(),
    };
    let files = dirs.iter().map(|d| at[0].join(d).join(name));
    let files = files.filter_map(|f| f.canonicalize().ok().filter(|f| f.is_file()));
    #[cfg(unix)]
    let files = files.filter(|f| f.metadata().is_ok_and(|m| m.mode() & 0o111 != 0));
    let work = at[0].join(at[1]).canonicalize();
    (files.take(1).last()).filter(|f| work.is_ok_and(|work| !f.starts_with(work)))
}

/// One tab: the read in flight, and the last answer with the time it came.
#[derive(Default)]
pub struct Tab {
    pub reading: Option<JoinHandle<Answer>>,
    pub got: Option<(Instant, Answer)>,
}

/// The reads of both tabs: at most one in flight for a tab, so the UI thread never waits;
/// dropping it stops them. `bin` (from `found`; run only if absolute) runs in `dir` (`None`: here).
#[derive(Default)]
pub struct Reads {
    pub tabs: [Tab; 2],
    pub bin: PathBuf,
    pub dir: Option<PathBuf>,
    stop: Arc<AtomicBool>,
}

impl Reads {
    /// Starts the read of the panel's `tab` if it is Tasks or MCP with none in flight.
    pub fn start(&mut self, tab: usize) {
        let at = tab.wrapping_sub(crate::panel::TASKS);
        if self.tabs.get(at).is_none_or(|tab| tab.reading.is_some()) {
            return;
        }
        let (mut cmd, stop) = (Command::new(&self.bin), self.stop.clone());
        let dir = self.dir.clone().unwrap_or(".".into());
        cmd.args(ARGV[at].split(' ')).current_dir(dir);
        let read = move || run(cmd, LIMITS, &stop).and_then(|json| parse(at, &json));
        self.tabs[at].reading = Builder::new().spawn(read).ok();
    }

    /// Takes the answer of each read that ended; one that broke off is an error too.
    pub fn poll(&mut self) {
        for tab in &mut self.tabs {
            if tab.reading.as_ref().is_some_and(JoinHandle::is_finished) {
                let got = tab.reading.take().and_then(|thread| thread.join().ok());
                let got = got.unwrap_or(Err("the read broke off".into()));
                tab.got = Some((Instant::now(), got));
            }
        }
    }
}

impl Drop for Reads {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let reads = self.tabs.iter_mut().filter_map(|tab| tab.reading.take());
        reads.for_each(|thread| drop(thread.join()));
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
                "#6|failed|try 3/3|docs-pass|api-notes|startup: no credential for the model",
                "#4|blocked|try 1/3|docs-pass|readme|gate: needs approval",
                "#5|queued|try 0/3|no batch||",
            ]
        );
        assert_eq!(
            rows(1, SERVERS),
            [
                "(invalid name)|stdio|enabled|invalid",
                "docs|http|disabled|valid",
                "files|stdio|enabled|valid",
            ]
        );
        // The servers stay in the order chela printed them.
        let server = |name: &str| {
            format!(r#"{{"name":"{name}","valid":true,"transport":"stdio","enabled":true}}"#)
        };
        let text = format!(r#"{{"servers":[{},{}]}}"#, server("zeta"), server("alpha"));
        assert_eq!(
            rows(1, &text),
            ["zeta|stdio|enabled|valid", "alpha|stdio|enabled|valid"]
        );
        assert!(parse(0, "[]").unwrap().is_empty());
        assert!(parse(1, r#"{"servers":[]}"#).unwrap().is_empty());
        // An id printed as a string is kept as it is.
        let text = r#"[{"id":"a.b-7","status":"done","attempt":1,"max_attempts":1,"new":[1]}]"#;
        assert_eq!(rows(0, text), ["#a.b-7|done|try 1/1|no batch||"]);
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
            ["#1|done|try 1/1|no batch||"]
        );
        assert_eq!(
            rows(1, &format!(r#"{{"servers":[{server}]}}"#)),
            ["a|stdio|enabled|valid"]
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
        let text = format!(
            r#"{{"servers":[{{"name":{quoted},"transport":"{long}","enabled":true,"valid":true}}]}}"#
        );
        let rows = parse(1, &text).unwrap();
        assert_eq!(rows[0], [clean, &"ก".repeat(64), "enabled", "valid"]);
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

    /// A missing chela is one error; on every system.
    #[test]
    fn missing_chela_is_an_error_not_a_panic() {
        let up = "../".repeat(std::env::current_dir().unwrap().components().count());
        let sh = format!("{up}bin/sh");
        // So is a program that is not absolute, also one that exists: `run` starts nothing
        // then, so a read never searches for a chela (review round 3, rule C).
        for bin in ["/nonexistent/chela-469", "", "sh", "./sh", "bin/sh", &sh] {
            let mut cmd = Command::new(bin);
            cmd.args(["-c", "echo '[]'"]);
            let got = run(cmd, LIMITS, &AtomicBool::new(false));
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

    fn reads_of(bin: impl Into<PathBuf>, dir: Option<PathBuf>) -> Reads {
        let mut reads = Reads::default();
        (reads.bin, reads.dir) = (bin.into(), dir);
        reads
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
        let got = run(cmd, max, &AtomicBool::new(false));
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
        // Its error output goes nowhere, so it cannot be written over the UI's screen.
        let null = "test /dev/stderr -ef /dev/null && test /dev/stdin -ef /dev/null && echo null";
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
        let (got, _) = sh("echo '[]'; exit 3", quick);
        assert_eq!(got.unwrap_err(), "chela exit status: 3");
        let (got, _) = sh("echo '[]'; kill -9 $$", quick);
        assert!(got.unwrap_err().starts_with("chela signal: 9"));
        // Stopped, as at a quit, it does not wait for the time limit.
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &format!("{noted}exec sleep 30")]);
        let at = Instant::now();
        let got = run(cmd, LIMITS, &AtomicBool::new(true));
        assert_eq!(got.unwrap_err(), "timed out");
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
}
