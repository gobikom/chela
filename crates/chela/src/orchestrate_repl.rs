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
    let one_line = chela_transport::session_spool::reader::one_typed_line(trimmed);
    (!wake && one_line && word).then(|| rest.trim())
}

/// The widest one reply line may be, in bytes; a longer one is cut (after redaction) so no
/// single `command_reply` event grows with a hostile or runaway child line.
const LINE_MAX_BYTES: usize = 4096;

/// `line` cut at `LINE_MAX_BYTES` on a char boundary, with a marker saying so.
fn cap_line(mut line: String) -> String {
    if line.len() > LINE_MAX_BYTES {
        let mut end = LINE_MAX_BYTES;
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        line.truncate(end);
        line.push_str(" ...[line truncated]");
    }
    line
}

/// The one place a reply is shown, every line redacted and capped. Text mode (`sink` is `None`)
/// prints to stderr; stream-json mode emits one `command_reply` event, which chela-tui renders.
pub(crate) fn say(r: &SecretRedactor, sink: Option<&StreamEmitter>, command: &str, text: &str) {
    say_coded(r, sink, command, None, text);
}

/// [`say`] with the outcome as a `code`; such a reply is sent even with no lines.
pub(crate) fn say_coded(
    r: &SecretRedactor,
    sink: Option<&StreamEmitter>,
    command: &str,
    code: Option<&str>,
    text: &str,
) {
    // Masked before the cut: half a token no longer looks like one.
    let safe = |l| chela_transport::scrub::final_mask(&r.one_line_safe(l)).into_owned();
    let lines: Vec<String> = text.lines().map(|l| cap_line(safe(l))).collect();
    match sink {
        None => lines
            .iter()
            .for_each(|l| chela_transport::feprintln!("{l}")),
        Some(_) if lines.is_empty() && code.is_none() => {}
        Some(emitter) => emitter.emit_lossy(&Event::CommandReply {
            command: command.to_string(),
            lines,
            code: code.map(str::to_string),
        }),
    }
}

#[cfg(unix)]
pub(crate) use imp::Runs;

#[cfg(not(unix))]
pub(crate) struct Runs;

#[cfg(not(unix))]
impl Runs {
    pub(crate) fn new(_restricted: bool, _sandbox_default: bool, _approval_channel: bool) -> Self {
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
    /// A non-zero exit shows fewer lines: it is usually the CLI's usage text.
    const TASKS_FAIL_MAX_LINES: usize = 20;
    const TASKS_QUOTE_HINT: &str = "[tasks] note: /tasks splits arguments on whitespace and has no quoting; a value with spaces (for example a --reason) cannot be typed here, run `chela tasks` from a shell";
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
        sandbox_default: bool,
        approval_channel: bool,
        runs: Vec<Run>,
    }

    /// Spawn from the chat's cwd in a separate session so terminal signals do not reach it.
    fn build_command(exe: &Path, sub: &str, args: &[String], cwd: &Path) -> Command {
        let mut cmd = Command::new(exe);
        cmd.arg(sub).args(args).current_dir(cwd);
        cmd.stdin(Stdio::null());
        chela_policy::child_env::harden_std(&mut cmd);
        // SAFETY: `setsid` is async-signal-safe.
        unsafe {
            cmd.pre_exec(|| match libc::setsid() {
                -1 => Err(std::io::Error::last_os_error()),
                _ => Ok(()),
            });
        }
        cmd
    }

    fn build_batch_command(
        exe: &Path,
        words: &[String],
        cwd: &Path,
        options: &OrchestrateOptions,
        sandbox_default: bool,
    ) -> Command {
        let mut cmd = build_command(exe, "orchestrate", words, cwd);
        if sandbox_default
            && matches!(
                options,
                OrchestrateOptions::Batch {
                    worker: crate::supervisor_cli::WorkerChoice::InProcess,
                    no_commands: false,
                    sandbox: None,
                    sandbox_default: false,
                    ..
                }
            )
        {
            cmd.arg("--sandbox-default");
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
        run_tasks_until(exe, words, cwd, timeout, &|| false)
    }

    /// `run_tasks` with a seam: `expired` is polled with the clock, so a test can end the wait
    /// the moment its stub is ready instead of racing the real bound.
    fn run_tasks_until(
        exe: &Path,
        words: &[String],
        cwd: &Path,
        timeout: Duration,
        expired: &dyn Fn() -> bool,
    ) -> String {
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
                Ok(None) if start.elapsed() < timeout && !expired() => {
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
        let note = match status {
            Ok(s) if s.success() => None,
            Ok(s) => Some(match s.code() {
                Some(code) => format!("exited {code}"),
                None => format!("killed by signal {}", s.signal().unwrap_or(0)),
            }),
            Err(why) => Some(format!("{why} after {}s; killed", timeout.as_secs())),
        };
        // A failure is mostly CLI usage text: keep the first lines (the error) and say how many
        // were left out, so it does not push the transcript away.
        let cap = if note.is_some() {
            TASKS_FAIL_MAX_LINES
        } else {
            TASKS_MAX_LINES
        };
        let mut lines: Vec<&str> = text.lines().collect();
        let more = lines.len().saturating_sub(cap);
        lines.truncate(cap);
        let mut reply = lines.join("\n");
        if more > 0 {
            let what = if note.is_some() {
                "omitted"
            } else {
                "not shown"
            };
            reply += &format!("\n[tasks] ... {more} more line(s) {what}");
        }
        let quoted = words
            .iter()
            .any(|w| w.starts_with(['"', '\'']) || w.ends_with(['"', '\'']));
        let hint = (note.is_some() && quoted).then_some(TASKS_QUOTE_HINT);
        let mut out = match (&note, reply.is_empty()) {
            (Some(note), true) => format!("[tasks] {note}"),
            (Some(note), false) => format!("{reply}\n[tasks] {note}"),
            (None, true) => "[tasks] (no output)".into(),
            (None, false) => reply,
        };
        if let Some(hint) = hint {
            out = format!("{out}\n{hint}");
        }
        out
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

        pub(crate) fn new(restricted: bool, sandbox_default: bool, approval_channel: bool) -> Self {
            Self {
                restricted,
                sandbox_default,
                approval_channel,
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
                let (id, pid, exit) = (&r.id, r.pid, r.exit.as_deref().unwrap_or_default());
                format!("[orchestrate] batch {id} {exit} (pid {pid}) — /orchestrate status {id}")
            })
            .collect()
        }

        /// What the end of a session tells: the batches that finished since the last [`Self::poll`],
        /// and by the same look those that keep running, and how to stop them.
        pub(crate) fn exit_notice(&mut self) -> Vec<String> {
            let mut notices = self.poll();
            let live = self.runs.iter().filter(|r| r.exit.is_none());
            notices.extend(live.map(|r| {
                let (id, pid) = (&r.id, r.pid);
                format!("[orchestrate] batch {id} (pid {pid}) is still running; stop it with: kill -TERM -{pid}")
            }));
            notices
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
            let options = OrchestrateOptions::parse(words)?;
            if self.approval_channel
                && self.sandbox_default
                && matches!(&options, OrchestrateOptions::Batch { worker, .. } if *worker != crate::supervisor_cli::WorkerChoice::InProcess)
            {
                return Err(
                    "an external worker cannot be confined; run chela orchestrate from a shell"
                        .into(),
                );
            }
            let (id, summary) = options.start_summary()?;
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
            let mut cmd = build_batch_command(&exe, words, &cwd, &options, self.sandbox_default);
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
                .chain(chela_policy::child_env::STARTUP_INJECTION_KEYS.map(String::from))
                .chain([
                    "CHELA_IRREVERSIBLE_GRANT".into(),
                    "CHELA_INPUT_EVENTS".into(),
                    "CHELA_TERMINAL_CHAT".into(),
                ])
                .collect();
            removed.sort();
            expect.sort();
            expect.dedup();
            assert_eq!(removed, expect);
        }

        #[test]
        fn batch_command_inherits_only_an_unset_native_sandbox() {
            let (exe, cwd) = (Path::new("/bin/chela"), Path::new("/w"));
            for (default, flags, added) in [
                (true, "", true),
                (true, "--worker in-process", true),
                (false, "", false),
                (true, "--sandbox read-only", false),
                (true, "--no-commands", false),
                (true, "--sandbox-default", false),
                (true, "--worker other", false),
            ] {
                let words = argv(&format!("--batch file.json {flags}"));
                let options = OrchestrateOptions::parse(&words).unwrap();
                let cmd = build_batch_command(exe, &words, cwd, &options, default);
                let mut want = vec!["orchestrate"];
                want.extend(words.iter().map(String::as_str));
                if added {
                    want.push("--sandbox-default");
                }
                assert_eq!(cmd.get_args().collect::<Vec<_>>(), want, "{flags}");
            }
        }

        #[test]
        fn plain_chat_checks_the_batch_for_an_external_worker() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("missing.json");
            let words = vec![
                "--batch".into(),
                path.display().to_string(),
                "--worker".into(),
                "exec-claude".into(),
                "--claude-bin".into(),
                "/bin/sh".into(),
            ];
            let error = Runs::new(false, true, false).start(&words).unwrap_err();
            assert_eq!(error, format!("{}: not a regular file", path.display()));
        }

        /// T4: the child leads a new session of its own (pid == sid != the REPL's sid).
        #[test]
        fn t4_child_gets_its_own_session() {
            let dir = tempfile::tempdir().unwrap();
            let cwd = dir.path().to_path_buf();
            let stub = cwd.join("stub");
            crate::exec_support::write_executable_mode(
                &stub,
                "#!/bin/sh\n: > \"$PWD/up\"\nexec /bin/sleep 30\n",
                0o700,
            );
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
            crate::exec_support::write_executable_mode(
                &path,
                format!("#!/bin/sh\n{body}\n"),
                0o700,
            );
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

        /// Reads a pid a stub wrote, waiting (bounded, generously) for it to appear.
        fn wait_pid(path: &Path) -> Option<i32> {
            let end = Instant::now() + Duration::from_secs(60);
            while Instant::now() < end {
                if let Some(pid) = std::fs::read_to_string(path)
                    .ok()
                    .and_then(|s| s.trim().parse().ok())
                {
                    return Some(pid);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            None
        }

        fn gone(pid: i32) -> bool {
            let end = Instant::now() + Duration::from_secs(10);
            while Instant::now() < end {
                // SAFETY: signal 0 only probes.
                if unsafe { libc::kill(pid, 0) } != 0 {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            false
        }

        /// The child is killed and reaped at the bound, grandchildren in its session included.
        /// The timeout is injected the moment the stub has written both pids (no clock race).
        #[test]
        fn tasks_timeout_kills_and_reaps_the_child() {
            let dir = tempfile::tempdir().unwrap();
            let (pidfile, gpidfile) = (dir.path().join("pid"), dir.path().join("gpid"));
            let exe = stub(
                dir.path(),
                &format!(
                    "echo $$ > {p}.tmp && mv {p}.tmp {p}\n/bin/sleep 60 &\necho $! > {g}.tmp && mv {g}.tmp {g}\nwait",
                    p = pidfile.display(),
                    g = gpidfile.display()
                ),
            );
            let ready = || {
                let up = |f: &Path| {
                    std::fs::read_to_string(f).is_ok_and(|s| s.trim().parse::<i32>().is_ok())
                };
                up(&pidfile) && up(&gpidfile)
            };
            let start = Instant::now();
            // The real clock never fires (an hour); `ready` ends the wait.
            let out = run_tasks_until(
                &exe,
                &argv("list"),
                dir.path(),
                Duration::from_secs(3600),
                &ready,
            );
            assert!(start.elapsed() < Duration::from_secs(60), "{out}");
            assert!(out.contains("[tasks] timed out"), "{out}");
            let pid = wait_pid(&pidfile).expect("leader pid");
            let gpid = wait_pid(&gpidfile).expect("grandchild pid");
            assert!(gone(pid), "the timed-out child is still alive");
            assert!(
                gone(gpid),
                "the grandchild in the child's session survived the timeout (leader-only kill)"
            );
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

        /// The byte cap: one 1 MiB line (no newline) keeps at most `TASKS_MAX_BYTES`.
        #[test]
        fn tasks_byte_cap_bounds_what_is_kept() {
            let dir = tempfile::tempdir().unwrap();
            let exe = stub(
                dir.path(),
                "head -c 1048576 /dev/zero | tr '\\0' x; echo; echo tail",
            );
            let out = run_tasks(&exe, &[], dir.path(), Duration::from_secs(60));
            assert!(out.len() <= TASKS_MAX_BYTES as usize + 64, "{}", out.len());
            assert!(!out.contains("tail"), "the tail past the cap was kept");
        }

        /// A failing child shows 20 lines and says how many were left out; a success keeps 200.
        #[test]
        fn tasks_failure_output_is_capped_at_twenty_lines() {
            let dir = tempfile::tempdir().unwrap();
            let flood = "i=0; while [ $i -lt 150 ]; do echo line$i; i=$((i+1)); done";
            let bad = stub(dir.path(), &format!("{flood}\nexit 10"));
            let out = run_tasks(&bad, &[], dir.path(), Duration::from_secs(20));
            assert!(out.contains("line19") && !out.contains("line20\n"), "{out}");
            assert!(out.contains("130 more line(s) omitted"), "{out}");
            assert!(out.ends_with("[tasks] exited 10"), "{out}");
            let ok = stub(dir.path(), flood);
            let out = run_tasks(&ok, &[], dir.path(), Duration::from_secs(20));
            assert!(out.contains("line149") && !out.contains("omitted"), "{out}");
        }

        /// A failed `/tasks` whose words carry a quote says there is no quoting; a clean run or
        /// plain words add nothing.
        #[test]
        fn tasks_failure_with_quoted_words_gets_the_no_quoting_hint() {
            let dir = tempfile::tempdir().unwrap();
            let bad = stub(dir.path(), "echo usage >&2; exit 10");
            let quoted = argv("deny 1 --reason \"too risky\"");
            let out = run_tasks(&bad, &quoted, dir.path(), Duration::from_secs(20));
            assert!(out.contains("no quoting"), "{out}");
            let out = run_tasks(&bad, &argv("deny 1"), dir.path(), Duration::from_secs(20));
            assert!(!out.contains("no quoting"), "{out}");
            let ok = stub(dir.path(), "echo fine");
            let out = run_tasks(&ok, &quoted, dir.path(), Duration::from_secs(20));
            assert!(!out.contains("no quoting"), "{out}");
        }

        /// 6C + the safety rule: a narrowed session may not approve what it could not start.
        #[test]
        fn tasks_refused_in_a_restricted_session() {
            for arg in ["list", "approve 1", ""] {
                assert_eq!(
                    Runs::new(true, true, false).tasks(arg),
                    TASKS_RESTRICTED,
                    "{arg}"
                );
            }
        }

        #[test]
        fn restricted_sessions_refuse_every_form() {
            let mut runs = Runs::new(true, true, false);
            let r = SecretRedactor::new(&Default::default());
            for arg in ["status", "stop x", "--batch f.json"] {
                assert_eq!(runs.command(arg, &r), RESTRICTED);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{cap_line, command_line, say, tasks_arg, LINE_MAX_BYTES};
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

    /// One reply line is cut at `LINE_MAX_BYTES` on a char boundary, with a marker; short
    /// lines are untouched.
    #[test]
    fn cap_line_cuts_on_a_char_boundary_and_marks_it() {
        assert_eq!(cap_line("short".into()), "short");
        let at_cap = "x".repeat(LINE_MAX_BYTES);
        assert_eq!(cap_line(at_cap.clone()), at_cap);
        // 'ก' is 3 bytes: the cap falls inside a char and must back up.
        let thai = "ก".repeat(LINE_MAX_BYTES);
        let cut = cap_line(thai);
        assert!(cut.ends_with("...[line truncated]"), "{cut}");
        assert!(cut.len() <= LINE_MAX_BYTES + 32, "{}", cut.len());
        let huge = cap_line("y".repeat(1 << 20));
        assert!(huge.len() <= LINE_MAX_BYTES + 32);
    }

    /// The event carries the capped line, not the 512 KB one.
    #[test]
    fn say_caps_each_line_in_the_event() {
        let rec = Recorder::default();
        let emitter = StreamEmitter::new(Box::new(rec.clone()), "test-agent");
        let r = SecretRedactor::new(&Default::default());
        say(&r, Some(&emitter), "tasks", &"z".repeat(300_000));
        let wire = String::from_utf8(rec.0.lock().unwrap().clone()).unwrap();
        assert!(wire.len() < 2 * LINE_MAX_BYTES, "{}", wire.len());
        assert!(wire.contains("line truncated"), "{wire}");
    }

    /// A token that the line cap would cut in two is masked whole first.
    #[test]
    fn say_masks_a_token_before_the_cut() {
        let rec = Recorder::default();
        let emitter = StreamEmitter::new(Box::new(rec.clone()), "test-agent");
        let r = SecretRedactor::new(&Default::default());
        let token = format!("dckr_pat_{}", "Ab3".repeat(9));
        let pad = "z ".repeat((LINE_MAX_BYTES - token.len() / 2) / 2);
        say(
            &r,
            Some(&emitter),
            "proposals",
            &format!("{pad}{token}{}", " z".repeat(99)),
        );
        let wire = String::from_utf8(rec.0.lock().unwrap().clone()).unwrap();
        assert!(wire.contains("line truncated"), "the token is at the cut");
        assert!(!wire.contains("Ab3Ab3"), "part of the token is shown");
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
