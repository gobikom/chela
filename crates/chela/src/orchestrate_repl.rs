//! `/orchestrate` in the plain REPL (chela#281 PR-281a): start, status and stop a detached
//! `chela orchestrate` child. The typed line is the consent; the grammar is the CLI's own
//! (`OrchestrateOptions::parse`); the batch outlives the session and `/exit` says so.
//! PR-281b adds `/tasks <args>` (a bounded `chela tasks` child) and routes every reply to the
//! `command_reply` event in stream-json mode.
use chela_context::redactor::SecretRedactor;
use chela_transport::{Event, StreamEmitter};

/// The argument of a one-line `/orchestrate[ <arg>]`; never for a wake turn.
pub(crate) fn command_line(trimmed: &str, wake: bool) -> Option<&str> {
    word_arg(trimmed, "/orchestrate", wake)
}

/// The argument of a one-line `/tasks[ <arg>]`; never for a wake turn.
pub(crate) fn tasks_arg(trimmed: &str, wake: bool) -> Option<&str> {
    word_arg(trimmed, "/tasks", wake)
}

fn word_arg<'a>(trimmed: &'a str, word: &str, wake: bool) -> Option<&'a str> {
    let rest = trimmed.strip_prefix(word)?;
    let word = rest.is_empty() || rest.starts_with(char::is_whitespace);
    // One typed line: no line break of any kind (\r, \x0b, \x0c, U+0085, U+2028, U+2029).
    let one_line = !trimmed
        .chars()
        .any(|c| c.is_control() && c != '\t' || matches!(c, '\u{2028}' | '\u{2029}'));
    (!wake && one_line && word).then(|| rest.trim())
}

/// The one place a reply is shown, every line redacted. Text mode (`sink` is `None`) prints to
/// stderr; stream-json mode emits one `command_reply` event, which chela-tui renders.
pub(crate) fn say(r: &SecretRedactor, sink: Option<&StreamEmitter>, command: &str, text: &str) {
    let lines: Vec<String> = text.lines().map(|l| r.one_line_safe(l)).collect();
    match sink {
        None => lines.iter().for_each(|l| eprintln!("{l}")),
        Some(_) if lines.is_empty() => {}
        Some(emitter) => emitter.emit_lossy(&Event::CommandReply {
            command: command.to_string(),
            lines,
        }),
    }
}

#[cfg(unix)]
pub(crate) use imp::Runs;

#[cfg(not(unix))]
pub(crate) struct Runs;

#[cfg(not(unix))]
impl Runs {
    pub(crate) fn new(_restricted: bool) -> Self {
        Self
    }
    pub(crate) fn poll(&mut self) -> Vec<String> {
        Vec::new()
    }
    pub(crate) fn exit_notice(&mut self) -> Vec<String> {
        Vec::new()
    }
    pub(crate) fn command(&mut self, _arg: &str, _r: &SecretRedactor) -> String {
        "[orchestrate] /orchestrate is available on Linux and macOS only".into()
    }
    pub(crate) fn tasks(&self, _arg: &str) -> String {
        "[tasks] /tasks is available on Linux and macOS only".into()
    }
}

#[cfg(unix)]
mod imp {
    use std::fs::{DirBuilder, File, OpenOptions};
    use std::io::Read;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::time::{Duration, Instant};

    use chela_context::ledger::canonical_cwd;
    use chela_context::redactor::SecretRedactor;
    use chela_context::SessionStore;

    use crate::batch_lock::{self, LockError};
    use crate::orchestrate_cli::{report_text, OrchestrateOptions};

    const USAGE: &str = "[orchestrate] usage: /orchestrate --batch FILE | --issues N,... --repo OWNER/NAME --batch-id ID --gh-bin PATH [flags] | status [ID] | stop ID";
    const TASKS_RESTRICTED: &str = "[tasks] this session runs with CLI restrictions; `chela tasks approve` could release a gated task this session could not start, so /tasks is off here; run `chela tasks` from a shell";
    const TASKS_TIMEOUT: Duration = Duration::from_secs(30);
    const TASKS_MAX_LINES: usize = 200;
    const TASKS_MAX_BYTES: u64 = 256 * 1024;
    const RESTRICTED: &str = "[orchestrate] this session runs with CLI restrictions the batch cannot inherit; run `chela orchestrate` from a shell";

    struct Run {
        id: String,
        pid: u32,
        child: Child,
        log: PathBuf,
        exit: Option<String>,
        announced: bool,
        /// SIGTERM already sent: a second one makes the child exit at once.
        stopped: bool,
    }

    /// The batches this session started. Children are reaped only here, on the REPL thread,
    /// so a pid is signalled only while this struct still holds its unreaped `Child`.
    pub(crate) struct Runs {
        restricted: bool,
        runs: Vec<Run>,
    }

    /// The child the REPL spawns: the typed argv under `sub` (`orchestrate` or `tasks`), the
    /// REPL's cwd and env minus the hardening removals (and the TUI-only `CHELA_INPUT_EVENTS`),
    /// in its own session so a terminal signal to the REPL does not reach it. Nothing is added.
    fn build_command(exe: &Path, sub: &str, args: &[String], cwd: &Path) -> Command {
        let mut cmd = Command::new(exe);
        cmd.arg(sub).args(args).current_dir(cwd);
        cmd.stdin(Stdio::null());
        chela_policy::child_env::harden_std(&mut cmd);
        cmd.env_remove("CHELA_INPUT_EVENTS");
        // SAFETY: `setsid` is async-signal-safe.
        unsafe {
            cmd.pre_exec(|| match libc::setsid() {
                -1 => Err(std::io::Error::last_os_error()),
                _ => Ok(()),
            });
        }
        cmd
    }

    fn create_private(path: &Path) -> std::io::Result<File> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        options.custom_flags(libc::O_NOFOLLOW).open(path)
    }

    fn runs_dir(home: &Path) -> std::io::Result<PathBuf> {
        let dir = home.join("orchestrate-runs");
        DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
        let meta = std::fs::symlink_metadata(&dir)?;
        let private = meta.mode() & 0o077 == 0 && meta.uid() == unsafe { libc::geteuid() };
        if !meta.is_dir() || !private {
            return Err(std::io::Error::other("not a private directory"));
        }
        Ok(dir)
    }

    fn describe(status: ExitStatus) -> String {
        match (status.code(), status.signal()) {
            (Some(0), _) => "exited 0 (clean)".into(),
            (Some(7), _) => "exited 7 (blocked: a gate is waiting)".into(),
            (Some(code), _) => format!("exited {code}"),
            (None, signal) => format!("killed by signal {}", signal.unwrap_or(0)),
        }
    }

    /// Reads a pipe on its own thread: keeps the first `TASKS_MAX_BYTES`, drains the rest so the
    /// child never blocks on a full pipe, and hands the text back over a channel.
    fn drain(pipe: Option<impl Read + Send + 'static>) -> std::sync::mpsc::Receiver<String> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut kept = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = (&mut pipe).take(TASKS_MAX_BYTES).read_to_end(&mut kept);
                let _ = std::io::copy(&mut pipe, &mut std::io::sink());
            }
            let _ = tx.send(String::from_utf8_lossy(&kept).into_owned());
        });
        rx
    }

    /// `exe tasks <words>` as a bounded synchronous child: stdin null, killed (its whole
    /// session) and reaped at `timeout`. Returns stdout then stderr, capped, plus a note for a
    /// non-zero exit; the caller redacts.
    fn run_tasks(exe: &Path, words: &[String], cwd: &Path, timeout: Duration) -> String {
        let mut cmd = build_command(exe, "tasks", words, cwd);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(e) => return format!("[tasks] cannot start chela tasks: {e}"),
        };
        let (out, err) = (drain(child.stdout.take()), drain(child.stderr.take()));
        let start = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) if start.elapsed() < timeout => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Ok(None) => break Err("timed out".to_string()),
                Err(e) => break Err(format!("state unknown ({e})")),
            }
        };
        if status.is_err() {
            let pgid = i32::try_from(child.id()).unwrap_or(0);
            // SAFETY: the child is this process's unreaped session leader (pid == pgid).
            if pgid > 1 {
                unsafe { libc::kill(-pgid, libc::SIGKILL) };
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        // A grandchild that escaped the session may hold a pipe open: do not wait on it.
        let grace = Duration::from_secs(2);
        let text = [out, err]
            .map(|rx| rx.recv_timeout(grace).unwrap_or_default())
            .concat();
        let mut lines: Vec<&str> = text.lines().collect();
        let more = lines.len().saturating_sub(TASKS_MAX_LINES);
        lines.truncate(TASKS_MAX_LINES);
        let mut reply = lines.join("\n");
        if more > 0 {
            reply += &format!("\n[tasks] ... {more} more line(s) not shown");
        }
        let note = match status {
            Ok(s) if s.success() => None,
            Ok(s) => Some(match s.code() {
                Some(code) => format!("exited {code}"),
                None => format!("killed by signal {}", s.signal().unwrap_or(0)),
            }),
            Err(why) => Some(format!("{why} after {}s; killed", timeout.as_secs())),
        };
        match (note, reply.is_empty()) {
            (Some(note), true) => format!("[tasks] {note}"),
            (Some(note), false) => format!("{reply}\n[tasks] {note}"),
            (None, true) => "[tasks] (no output)".into(),
            (None, false) => reply,
        }
    }

    impl Runs {
        /// `/tasks <args>`: `chela tasks <args>` with the CLI's own grammar and exit codes. Off
        /// in a restricted session: `approve` can release a gated task the session could not
        /// have started.
        pub(crate) fn tasks(&self, arg: &str) -> String {
            if self.restricted {
                return TASKS_RESTRICTED.into();
            }
            let words: Vec<String> = arg.split_whitespace().map(String::from).collect();
            let run = std::env::current_exe()
                .and_then(|exe| std::env::current_dir().map(|cwd| (exe, cwd)));
            match run {
                Ok((exe, cwd)) => run_tasks(&exe, &words, &cwd, TASKS_TIMEOUT),
                Err(e) => format!("[tasks] cannot locate chela: {e}"),
            }
        }

        pub(crate) fn new(restricted: bool) -> Self {
            Self {
                restricted,
                runs: Vec::new(),
            }
        }

        fn refresh(&mut self) {
            for run in self.runs.iter_mut().filter(|r| r.exit.is_none()) {
                match run.child.try_wait() {
                    Ok(Some(status)) => run.exit = Some(describe(status)),
                    Ok(None) => {}
                    Err(e) => run.exit = Some(format!("state unknown ({e})")),
                }
            }
        }

        /// Notices for batches that finished since the last call; shown before the next line runs.
        pub(crate) fn poll(&mut self) -> Vec<String> {
            self.refresh();
            let done = self
                .runs
                .iter_mut()
                .filter(|r| r.exit.is_some() && !r.announced);
            done.map(|r| {
                r.announced = true;
                let (id, exit) = (&r.id, r.exit.as_deref().unwrap_or_default());
                format!("[orchestrate] batch {id} {exit} — /orchestrate status {id}")
            })
            .collect()
        }

        /// What `/exit` leaves behind: the batches keep running, and how to stop them.
        pub(crate) fn exit_notice(&mut self) -> Vec<String> {
            self.refresh();
            let live = self.runs.iter().filter(|r| r.exit.is_none());
            live.map(|r| {
                let (id, pid) = (&r.id, r.pid);
                format!("[orchestrate] batch {id} (pid {pid}) is still running; stop it with: kill -TERM -{pid}")
            })
            .collect()
        }

        pub(crate) fn command(&mut self, arg: &str, r: &SecretRedactor) -> String {
            if self.restricted {
                return RESTRICTED.into();
            }
            let words: Vec<String> = arg.split_whitespace().map(String::from).collect();
            match words.iter().map(String::as_str).collect::<Vec<_>>()[..] {
                [] | ["status", _, _, ..] | ["stop"] | ["stop", _, _, ..] => USAGE.into(),
                ["status"] => self.list(),
                ["status", id] => {
                    report_text(id, r).unwrap_or_else(|e| format!("[orchestrate] status {id}: {e}"))
                }
                ["stop", id] => self.stop(id),
                _ => self.start(&words).unwrap_or_else(|e| {
                    format!(
                        "[orchestrate] {}",
                        e.trim_start_matches("chela orchestrate: ")
                    )
                }),
            }
        }

        fn list(&mut self) -> String {
            self.refresh();
            let rows = self.runs.iter().map(|r| {
                let state = r.exit.as_deref().unwrap_or("running");
                format!(
                    "[orchestrate] {} pid {} {state}; log {}",
                    r.id,
                    r.pid,
                    r.log.display()
                )
            });
            let rows: Vec<String> = rows.collect();
            match rows.is_empty() {
                true => "[orchestrate] no batch was started by this session".into(),
                false => rows.join("\n"),
            }
        }

        fn stop(&mut self, id: &str) -> String {
            self.refresh();
            let Some(run) = self
                .runs
                .iter_mut()
                .find(|r| r.id == id && r.exit.is_none())
            else {
                return format!("[orchestrate] no running batch {id} was started by this session");
            };
            if run.stopped {
                return format!("[orchestrate] batch {id} is already stopping; a second signal would force it, so none was sent");
            }
            let pgid = i32::try_from(run.pid).unwrap_or(0);
            // SAFETY: the child is this process's unreaped session leader (pid == pgid).
            match pgid > 1 && unsafe { libc::kill(-pgid, libc::SIGTERM) } == 0 {
                true => {
                    run.stopped = true;
                    format!("[orchestrate] sent SIGTERM to batch {id} (pid {pgid}); it stops after its grace period")
                }
                false => format!("[orchestrate] could not signal batch {id}"),
            }
        }

        fn start(&mut self, words: &[String]) -> Result<String, String> {
            let (id, summary) = OrchestrateOptions::parse(words)?.start_summary()?;
            self.refresh();
            if let Some(run) = self.runs.iter().find(|r| r.id == id && r.exit.is_none()) {
                return Err(format!(
                    "batch {id} is already running in this session (pid {})",
                    run.pid
                ));
            }
            let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
            let canon = canonical_cwd(&cwd).map_err(|e| e.to_string())?;
            let canon = canon.as_str();
            let store = SessionStore::default_path();
            let home = store.parent().unwrap_or(Path::new("."));
            // UX only: the child takes the real lock; a lost race is its exit 2.
            match batch_lock::acquire(home, canon, &id) {
                Ok(_) => {}
                Err(LockError::Busy(lock)) => {
                    let lock = lock.display();
                    return Err(format!("another chela orchestrate is driving batch {id} (lock {lock}); not started"));
                }
                Err(LockError::Io(e)) => {
                    return Err(format!("cannot take the batch driver lock: {e}"))
                }
            }
            let dir =
                runs_dir(home).map_err(|e| format!("cannot prepare the run directory: {e}"))?;
            let lock = batch_lock::lock_path(home, canon, &id);
            let stamp = std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_nanos());
            let stem = format!(
                "{}-{stamp}",
                lock.file_stem().unwrap_or_default().to_string_lossy()
            );
            let (log, report) = (
                dir.join(format!("{stem}.log")),
                dir.join(format!("{stem}.report")),
            );
            let open = |p: &Path| {
                create_private(p).map_err(|e| format!("cannot create {}: {e}", p.display()))
            };
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let mut cmd = build_command(&exe, "orchestrate", words, &cwd);
            cmd.stdout(open(&report)?).stderr(open(&log)?);
            let child = cmd
                .spawn()
                .map_err(|e| format!("cannot start chela orchestrate: {e}"))?;
            let pid = child.id();
            let shown = log.display().to_string();
            self.runs.push(Run {
                id: id.clone(),
                pid,
                child,
                log,
                exit: None,
                announced: false,
                stopped: false,
            });
            Ok(format!("[orchestrate] started batch {id} (pid {pid}): {summary}; log {shown}; /orchestrate status {id} | /orchestrate stop {id}"))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::time::Duration;

        fn argv(line: &str) -> Vec<String> {
            line.split_whitespace().map(String::from).collect()
        }

        /// T4: the spawn is the typed argv under `orchestrate`, the same cwd, and the env only
        /// loses keys: the grant, the startup-injection keys, and the TUI-only input flag.
        #[test]
        fn t4_spawn_adds_nothing_and_removes_only_the_documented_keys() {
            let line = "--issues 1,2 --repo o/n --batch-id b --gh-bin /bin/gh --worker exec-claude --claude-bin /bin/c --max-parallel 2 --quiet";
            let (exe, cwd) = (Path::new("/bin/chela"), Path::new("/w"));
            let cmd = build_command(exe, "orchestrate", &argv(line), cwd);
            let mut want = vec!["orchestrate".to_string()];
            want.extend(argv(line));
            let got: Vec<_> = cmd
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            assert_eq!(got, want);
            assert_eq!(cmd.get_program(), exe);
            assert_eq!(cmd.get_current_dir(), Some(cwd));
            let mut removed: Vec<String> = cmd
                .get_envs()
                .map(|(k, v)| {
                    assert!(v.is_none(), "{k:?} was set");
                    k.to_string_lossy().into_owned()
                })
                .collect();
            let mut expect: Vec<String> = chela_policy::child_env::startup_injection_keys()
                .iter()
                .map(|k| k.to_string_lossy().into_owned())
                .chain([
                    "CHELA_IRREVERSIBLE_GRANT".into(),
                    "CHELA_INPUT_EVENTS".into(),
                ])
                .collect();
            removed.sort();
            expect.sort();
            expect.dedup();
            assert_eq!(removed, expect);
        }

        /// T4: the child leads a new session of its own (pid == sid != the REPL's sid).
        #[test]
        fn t4_child_gets_its_own_session() {
            let dir = tempfile::tempdir().unwrap();
            let cwd = dir.path().to_path_buf();
            let stub = cwd.join("stub");
            std::fs::write(&stub, "#!/bin/sh\n: > \"$PWD/up\"\nexec /bin/sleep 30\n").unwrap();
            std::fs::set_permissions(&stub, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .unwrap();
            let mut child = build_command(&stub, "orchestrate", &[], &cwd)
                .spawn()
                .unwrap();
            let pid = i32::try_from(child.id()).unwrap();
            let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !cwd.join("up").exists() {
                assert!(std::time::Instant::now() < end, "stub never ran");
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            // SAFETY: plain syscalls on a live child.
            let (sid, mine) = unsafe { (libc::getsid(pid), libc::getsid(0)) };
            let _ = child.kill();
            let _ = child.wait();
            assert_eq!(sid, pid);
            assert_ne!(sid, mine);
        }

        /// 5A: the REPL grammar is the CLI's, including `--max-parallel` (chela#282).
        #[test]
        fn t5a_max_parallel_parses_like_the_cli() {
            let ok = argv("--batch f.json --max-parallel 2");
            assert!(OrchestrateOptions::parse(&ok).is_ok());
            assert!(OrchestrateOptions::parse(&argv("--report rel"))
                .unwrap()
                .start_summary()
                .is_err());
        }

        fn stub(dir: &Path, body: &str) -> PathBuf {
            let path = dir.join("stub");
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .unwrap();
            path
        }

        /// 6C: `tasks` + the typed words, stdout then stderr, and a non-zero exit is named.
        #[test]
        fn tasks_passes_argv_through_and_shows_stdout_stderr_and_exit() {
            let dir = tempfile::tempdir().unwrap();
            let exe = stub(dir.path(), "echo \"argv:$*\"; echo oops >&2; exit 2");
            let out = run_tasks(
                &exe,
                &argv("bogus --x"),
                dir.path(),
                Duration::from_secs(20),
            );
            assert!(out.contains("argv:tasks bogus --x"), "{out}");
            assert!(out.contains("oops"), "{out}");
            assert!(out.contains("[tasks] exited 2"), "{out}");
            let ok = stub(dir.path(), "echo fine");
            let out = run_tasks(&ok, &[], dir.path(), Duration::from_secs(20));
            assert!(out.contains("fine") && !out.contains("exited"), "{out}");
        }

        /// The child's stdin is null: a tool that reads it sees EOF at once, never the REPL's input.
        #[test]
        fn tasks_child_has_no_stdin() {
            let dir = tempfile::tempdir().unwrap();
            let exe = stub(
                dir.path(),
                "if read x; then echo got-input; else echo eof; fi",
            );
            let out = run_tasks(&exe, &[], dir.path(), Duration::from_secs(20));
            assert!(out.contains("eof"), "{out}");
        }

        /// The child is killed and reaped at the bound, grandchildren in its session included.
        #[test]
        fn tasks_timeout_kills_and_reaps_the_child() {
            let dir = tempfile::tempdir().unwrap();
            let pidfile = dir.path().join("pid");
            let exe = stub(
                dir.path(),
                &format!("echo $$ > {}\n/bin/sleep 60 &\nwait", pidfile.display()),
            );
            let start = std::time::Instant::now();
            let out = run_tasks(&exe, &argv("list"), dir.path(), Duration::from_millis(500));
            assert!(start.elapsed() < Duration::from_secs(20), "{out}");
            assert!(out.contains("[tasks] timed out"), "{out}");
            let pid: i32 = std::fs::read_to_string(&pidfile)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            // SAFETY: signal 0 only probes; the child was reaped, so the pid is gone.
            let alive = unsafe { libc::kill(pid, 0) } == 0;
            assert!(!alive, "the timed-out child is still alive");
        }

        /// Output is bounded: a flood is cut with a note, and the child is not left blocked.
        #[test]
        fn tasks_output_is_bounded() {
            let dir = tempfile::tempdir().unwrap();
            let exe = stub(
                dir.path(),
                "i=0; while [ $i -lt 5000 ]; do echo line$i; i=$((i+1)); done",
            );
            let out = run_tasks(&exe, &[], dir.path(), Duration::from_secs(20));
            assert!(
                out.lines().count() <= TASKS_MAX_LINES + 2,
                "{}",
                out.lines().count()
            );
            assert!(out.contains("more line"), "{out}");
        }

        /// 6C + the safety rule: a narrowed session may not approve what it could not start.
        #[test]
        fn tasks_refused_in_a_restricted_session() {
            for arg in ["list", "approve 1", ""] {
                assert_eq!(Runs::new(true).tasks(arg), TASKS_RESTRICTED, "{arg}");
            }
        }

        #[test]
        fn restricted_sessions_refuse_every_form() {
            let mut runs = Runs::new(true);
            let r = SecretRedactor::new(&Default::default());
            for arg in ["status", "stop x", "--batch f.json"] {
                assert_eq!(runs.command(arg, &r), RESTRICTED);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{command_line, say, tasks_arg};
    use chela_context::redactor::SecretRedactor;
    use chela_transport::StreamEmitter;
    use std::sync::{Arc, Mutex};

    /// T1/T3: only a one-line `/orchestrate` word, never a wake turn, never a paste.
    #[test]
    fn t1_t3_command_line_table() {
        let arg = |t, wake| command_line(t, wake);
        assert_eq!(arg("/orchestrate", false), Some(""));
        assert_eq!(arg("/orchestrate status", false), Some("status"));
        assert_eq!(arg("/orchestrate   stop  rel ", false), Some("stop  rel"));
        assert_eq!(arg("/orchestratex", false), None);
        assert_eq!(arg("/orchestrate\nstatus", false), None);
        for sep in ['\r', '\x0b', '\x0c', '\u{85}', '\u{2028}', '\u{2029}'] {
            let line = format!("/orchestrate a{sep}b");
            assert_eq!(command_line(&line, false), None, "{sep:?}");
        }
        assert_eq!(arg("run /orchestrate", false), None);
        assert_eq!(arg("/orchestrate --batch f.json", true), None);
    }

    /// T1 for `/tasks`: same gate as `/orchestrate` (one typed line, never a wake turn).
    #[test]
    fn tasks_arg_table() {
        assert_eq!(tasks_arg("/tasks", false), Some(""));
        assert_eq!(tasks_arg("/tasks list --json", false), Some("list --json"));
        assert_eq!(tasks_arg("/tasks   approve  3 ", false), Some("approve  3"));
        assert_eq!(tasks_arg("/tasksx", false), None);
        assert_eq!(tasks_arg("/task list", false), None);
        assert_eq!(tasks_arg("/tasks\nlist", false), None);
        for sep in ['\r', '\x0b', '\x0c', '\u{85}', '\u{2028}', '\u{2029}'] {
            let line = format!("/tasks a{sep}b");
            assert_eq!(tasks_arg(&line, false), None, "{sep:?}");
        }
        assert_eq!(tasks_arg("run /tasks list", false), None);
        // T3: a wake turn whose text is `/tasks approve 1` is never a command.
        assert_eq!(tasks_arg("/tasks approve 1", true), None);
        assert_eq!(command_line("/tasks list", false), None);
        assert_eq!(tasks_arg("/orchestrate status", false), None);
    }

    #[derive(Clone, Default)]
    struct Recorder(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Recorder {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// In stream-json mode `say` emits one redacted `command_reply`; nothing else is written.
    #[test]
    fn say_emits_one_redacted_command_reply() {
        let rec = Recorder::default();
        let emitter = StreamEmitter::new(Box::new(rec.clone()), "test-agent");
        let r = SecretRedactor::new(&Default::default());
        let key = "sk-ant-0123456789abcdefghijklmnopqrstuvwxyz";
        say(
            &r,
            Some(&emitter),
            "tasks",
            &format!("first {key}\nsecond\x1b[31m red"),
        );
        let wire = String::from_utf8(rec.0.lock().unwrap().clone()).unwrap();
        assert_eq!(wire.lines().count(), 1, "{wire}");
        let v: serde_json::Value = serde_json::from_str(wire.lines().next().unwrap()).unwrap();
        assert_eq!(v["type"], "command_reply");
        assert_eq!(v["command"], "tasks");
        let lines = v["lines"].as_array().unwrap();
        assert_eq!(lines.len(), 2);
        assert!(!wire.contains(key) && !wire.contains("\\u001b"), "{wire}");
        assert!(lines[0].as_str().unwrap().starts_with("first "));
        // An empty reply emits nothing.
        let before = rec.0.lock().unwrap().len();
        say(&r, Some(&emitter), "tasks", "");
        assert_eq!(rec.0.lock().unwrap().len(), before);
    }
}
