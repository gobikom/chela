//! The signed channel of `--answer-approvals` (chela#471, Linux and macOS): what each line and answer
//! of the user becomes on chela's stdin. The first line is the session key (`auth_init`), then
//! every line is a frame signed with it. Only key handlers write here: nothing chela or the model
//! prints can become a frame. All of it but the key itself is built on every OS.

use std::io::{Error, Result, Write};
use std::path::PathBuf;

use serde_json::{json, Value};

use crate::{events::Listed, slash};

/// The longest line chela reads (`session_spool::INPUT_LINE_MAX_BYTES`): it drops a longer one
/// without an answer, so none is sent.
const LINE_MAX: usize = 64 * 1024;
const NOT_HERE: &str =
    "is not available while approvals are answered here; restart without --answer-approvals";

#[cfg(any(target_os = "linux", target_os = "macos", all(test, unix)))]
pub use chela_transport::session_spool::reader::one_typed_line;
#[cfg(any(target_os = "linux", target_os = "macos", all(test, unix)))]
use chela_transport::session_spool::reader::{command_args_ok, COMMAND_NAMES};
#[cfg(not(any(target_os = "linux", target_os = "macos", all(test, unix))))]
pub fn one_typed_line(text: &str) -> bool {
    !text
        .chars()
        .any(|c| c.is_control() && c != '\t' || matches!(c, '\u{2028}' | '\u{2029}'))
}
/// No session has the channel on another system.
#[cfg(not(any(target_os = "linux", target_os = "macos", all(test, unix))))]
const COMMAND_NAMES: [&str; 0] = [];
#[cfg(not(any(target_os = "linux", target_os = "macos", all(test, unix))))]
fn command_args_ok(_: &str) -> bool {
    false
}

/// The commands of chela's plain chat that the slash list does not name, and a bare `/`.
const MORE: [&str; 4] = ["", "queue", "proactive", "proposals"];

/// The session key as the wire uses it: chela-transport's `SessionKey`, which wipes itself.
pub trait Key {
    fn hello(&self, out: &mut dyn Write) -> Result<()>;
    fn sign(&self, frame: &Value) -> String;
}

#[cfg(any(target_os = "linux", target_os = "macos", all(test, unix)))]
impl Key for chela_transport::session_spool::input::SessionKey {
    fn hello(&self, out: &mut dyn Write) -> Result<()> {
        self.write_auth_init(out)
    }
    fn sign(&self, frame: &Value) -> String {
        chela_transport::session_spool::input::sign_frame(self, frame)
    }
}

/// Another process of the same user then cannot read this one's memory through `/proc` or attach
/// to it.
#[cfg(target_os = "linux")]
fn harden() -> Result<()> {
    // SAFETY: PR_SET_DUMPABLE takes one integer and touches no memory of ours.
    match unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } {
        0 => Ok(()),
        _ => Err(Error::last_os_error()),
    }
}

/// chela#609: the barrier on macOS is this program's own signature with hardened runtime;
/// `PT_DENY_ATTACH` and a zero core limit (the chela it starts inherits it) are extra layers. The
/// System Integrity Protection of the machine is chela's to check: it refuses the channel when
/// that is relaxed, before it reads the key, and the key is then used for nothing.
#[cfg(target_os = "macos")]
fn harden() -> Result<()> {
    // From xnu `bsd/sys/codesign.h` (not in the public SDK), as in chela's `session_mode.rs`:
    // https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h
    const CS_OPS_STATUS: libc::c_uint = 0;
    const CS_OPS_ENTITLEMENTS_BLOB: libc::c_uint = 7;
    extern "C" {
        fn csops(p: libc::pid_t, op: libc::c_uint, to: *mut libc::c_void, n: usize) -> libc::c_int;
    }
    let read = |op, to: &mut [u8]| {
        // SAFETY: the kernel writes at most `to.len()` bytes into `to`.
        unsafe { csops(libc::getpid(), op, to.as_mut_ptr().cast(), to.len()) == 0 }
    };
    let (mut flags, mut blob) = ([0u8; 4], [0u8; 8]);
    let flags = read(CS_OPS_STATUS, &mut flags).then(|| u32::from_ne_bytes(flags));
    // No entitlements reads back as an empty 8-byte header; more does not fit, and the call fails.
    let bare = read(CS_OPS_ENTITLEMENTS_BLOB, &mut blob) && blob == [0u8; 8];
    signed(flags, bare).map_err(Error::other)?;
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: PT_DENY_ATTACH reads neither the address nor the data; `none` outlives its call.
    let done = unsafe {
        libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) == 0
            && libc::setrlimit(libc::RLIMIT_CORE, &none) == 0
    };
    done.then_some(()).ok_or_else(Error::last_os_error)
}

/// Whether a program with these code-signing `flags` (`None`: not read), and with no entitlement
/// when `bare`, may hold the key. The same rule as chela's own (`approval_channel_code_signing`).
#[cfg(any(target_os = "macos", test))]
fn signed(flags: Option<u32>, bare: bool) -> std::result::Result<(), String> {
    const CS_VALID: u32 = 0x0000_0001;
    const CS_GET_TASK_ALLOW: u32 = 0x0000_0004;
    const CS_RUNTIME: u32 = 0x0001_0000;
    const CS_DEBUGGED: u32 = 0x1000_0000;
    let why = match flags {
        None => "its code signature could not be read",
        Some(f) if f & CS_DEBUGGED != 0 => "it has been debugged",
        Some(f) if f & CS_VALID == 0 => "its code signature is not valid",
        Some(f) if f & CS_RUNTIME == 0 => "it is not signed with hardened runtime",
        Some(f) if f & CS_GET_TASK_ALLOW != 0 || !bare => "it is signed with entitlements",
        Some(_) => return Ok(()),
    };
    Err(format!(
        "chela-tui cannot keep the key safe: {why}. Sign it, and chela too, with \
         `codesign -f -s - -o runtime <path>`, and start again"
    ))
}

/// The session key, made only in a process that is hardened first.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn session_key() -> Result<Box<dyn Key>> {
    harden()?;
    let key = chela_transport::session_spool::input::SessionKey::generate()?;
    Ok(Box::new(key))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn session_key() -> Result<Box<dyn Key>> {
    Err(Error::other("it works only on Linux and macOS"))
}

/// The writer of one session: its key and the number of its last frame.
pub struct Wire {
    key: Box<dyn Key>,
    n: u64,
}

impl Wire {
    /// Makes the key, before chela is started.
    pub fn open() -> Result<Self> {
        session_key().map(Self::new)
    }

    pub fn new(key: Box<dyn Key>) -> Self {
        Self { key, n: 0 }
    }

    /// The first line of the session, before anything the user types.
    pub fn hello(&self, out: &mut dyn Write) -> Result<()> {
        self.key.hello(out)
    }

    /// Signs `frame` and writes it in one write; returns the id chela will acknowledge. A frame
    /// that is too long is not written. A number is used once, also when the write fails.
    pub fn send(&mut self, out: &mut dyn Write, mut frame: Value) -> Result<String> {
        self.n += 1;
        let id = format!("t{}", self.n);
        (frame["id"], frame["epoch"], frame["n"]) = (json!(id), json!(0), json!(self.n));
        let line = self.key.sign(&frame) + "\n";
        if line.len() > LINE_MAX {
            return Err(Error::other("it is too long (64 KiB at most)"));
        }
        out.write_all(line.as_bytes())?;
        out.flush()?;
        Ok(id)
    }

    pub fn last_number(&self) -> u64 {
        self.n
    }

    /// The id of the last frame.
    pub fn last_id(&self) -> String {
        format!("t{}", self.n)
    }
}

/// Whether a line may start with `/name`, and so whether the `/` list offers it: a skill, or a
/// command that has a frame or is answered on screen. `commands`: `process_start.commands`.
pub fn offered(name: &str, commands: &[String]) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(name, "model" | "steer" | "stop" | "help" | "exit" | "quit")
        || commands.iter().any(|command| command == name)
        || !MORE.contains(&&*lower) && !slash::COMMANDS.iter().any(|(command, _)| *command == lower)
}

/// Whether a chela of this version takes `/name`: before `process_start` it may still announce it.
pub fn may_come(name: &str) -> bool {
    COMMAND_NAMES.contains(&name)
}

/// `STOP` and `/stop` cancel. `/steer` and `/model <name>` need no announcement;
/// other chela commands use `process_start.commands` (`None` before startup).
pub fn frame_for(text: &str, skills: &[Listed], commands: Option<&[String]>) -> Result<Value> {
    let line = text.trim();
    if matches!(line, "STOP" | "/stop") {
        return Ok(json!({"type": "interrupt"}));
    }
    if let Some(rest) = line.strip_prefix("/steer").filter(|rest| {
        rest.is_empty() || rest.starts_with(|c: char| c.is_whitespace() || c.is_control())
    }) {
        if !one_typed_line(line) {
            return Err(Error::other(
                "/steer takes one line, without control characters",
            ));
        }
        let rest = rest.trim();
        if rest.is_empty() {
            return Err(Error::other("/steer needs text: /steer <text>"));
        }
        return Ok(json!({"type": "steer", "text": rest}));
    }
    let word = line.strip_prefix('/').filter(|rest| !rest.contains('\n'));
    let (name, rest) = word.map_or(("", ""), |word| {
        word.split_once(char::is_whitespace).unwrap_or((word, ""))
    });
    let rest = rest.trim();
    // The part before `rest` too: a pasted line break there is no typed command either.
    let one_line = command_args_ok(rest) && command_args_ok(&line[..line.len() - rest.len()]);
    if name == "model" && !rest.is_empty() && !rest.starts_with('-') {
        if !one_line || rest.len() > 128 || rest.contains('\t') {
            let why = "/model takes one name of at most 128 bytes, without control characters";
            return Err(Error::other(why));
        }
        return Ok(json!({"type": "set_model", "model": rest}));
    }
    let starting = commands.is_none();
    let commands = commands.unwrap_or_default();
    if starting && may_come(name) {
        let why = format!("chela is still starting; send /{name} again when it has started");
        return Err(Error::other(why));
    }
    let announced = commands.iter().any(|command| command == name);
    if name == "model" && !(announced && matches!(rest, "" | "--list")) {
        if announced && rest.starts_with('-') {
            let given = crate::queue::preview(rest);
            return Err(Error::other(format!(
                "unknown option `{given}` — use /model, /model --list, or /model <name>"
            )));
        }
        return Err(Error::other("/model needs a model name here"));
    }
    let bare = matches!(name, "stop" | "help" | "exit" | "quit") || announced && name == "retry";
    if !rest.is_empty() && bare {
        return Err(Error::other(format!("/{name} takes no argument")));
    }
    if word.is_some() && announced {
        if !one_line {
            let why = "takes one line of at most 4096 bytes, without control characters";
            return Err(Error::other(format!("/{name} {why}")));
        }
        return Ok(json!({"type": "command", "name": name, "args": rest}));
    }
    if word.is_some() && !offered(name, commands) {
        return Err(Error::other(format!("/{name} {NOT_HERE}")));
    }
    if skills.iter().any(|(skill, ..)| skill == name) {
        return Ok(json!({"type": "prompt", "skill": name, "text": rest}));
    }
    Ok(json!({"type": "prompt", "text": line}))
}

/// chela's arguments with the channel on. Framed input has no default sandbox, and without one
/// chela refuses commands instead of asking, so `workspace-write` is added unless the user chose
/// a sandbox or a policy: in `extra`, or (`configured`) in chela's config.
pub fn args(extra: &[String], configured: bool) -> Vec<String> {
    let mut out = vec!["--input-format", "stream-json", "--approval-channel"];
    let chosen = |a: &String| matches!(a.split('=').next(), Some("--sandbox" | "--policy"));
    if !configured && !extra.iter().any(chosen) {
        out.extend(["--sandbox", "workspace-write"]);
    }
    let out = out.into_iter().map(String::from);
    out.chain(extra.iter().cloned()).collect()
}

/// The folder of chela's config file: its own `chela` folder, else `~/.chela`. A relative one is
/// refused, as chela does: a file of the work folder would decide about the sandbox.
pub fn config_home(chela: Option<PathBuf>, home: Option<PathBuf>) -> Option<PathBuf> {
    let dir = chela.or_else(|| home.map(|home| home.join(".chela")));
    dir.filter(|dir| dir.is_absolute())
}

/// Whether the config file in `home` names a sandbox preset.
pub fn configured(home: Option<PathBuf>) -> bool {
    let text = home.and_then(|home| std::fs::read_to_string(home.join("config.json")).ok());
    let config = text.and_then(|text| serde_json::from_str::<Value>(&text).ok());
    config.is_some_and(|config| config["sandbox"]["preset"].is_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn frame(text: &str) -> std::result::Result<Value, String> {
        frame_with(text, &[])
    }

    #[cfg(unix)]
    fn frame_with(text: &str, commands: &[String]) -> std::result::Result<Value, String> {
        let skills = [("deploy".to_string(), String::new(), String::new())];
        frame_for(text, &skills, Some(commands)).map_err(|e| e.to_string())
    }

    /// D1: what each kind of line becomes, and that no other chela command has a frame.
    #[cfg(unix)]
    #[test]
    fn each_line_becomes_its_frame_or_is_refused() {
        for (line, want) in [
            ("hi", json!({"type": "prompt", "text": "hi"})),
            (" a\n b ", json!({"type": "prompt", "text": "a\n b"})),
            ("/model opus", json!({"type": "set_model", "model": "opus"})),
            ("STOP", json!({"type": "interrupt"})),
            (" /stop ", json!({"type": "interrupt"})),
            (
                "/deploy",
                json!({"type": "prompt", "skill": "deploy", "text": ""}),
            ),
            (
                "/deploy  to prod",
                json!({"type": "prompt", "skill": "deploy", "text": "to prod"}),
            ),
            ("/nope x", json!({"type": "prompt", "text": "/nope x"})),
            ("/steer  go on ", json!({"type": "steer", "text": "go on"})),
            ("stop it", json!({"type": "prompt", "text": "stop it"})),
            (
                "/status\nof the build",
                json!({"type": "prompt", "text": "/status\nof the build"}),
            ),
        ] {
            assert_eq!(frame(line), Ok(want), "{line:?}");
        }
        for (command, _) in slash::COMMANDS {
            let alone = matches!(*command, "stop" | "help" | "exit" | "quit");
            for name in [command.to_string(), command.to_uppercase()] {
                let why = frame(&format!("/{name} x"));
                match (*command, name == *command) {
                    ("model" | "steer", true) => assert!(why.is_ok()),
                    (_, true) if alone => {
                        assert_eq!(why, Err(format!("/{name} takes no argument")))
                    }
                    _ => assert_eq!(why, Err(format!("/{name} {NOT_HERE}"))),
                }
            }
        }
        for line in ["/", "/ x", "/queue", "/Proactive on", "/proposals"] {
            assert!(frame(line).unwrap_err().ends_with(NOT_HERE), "{line}");
        }
        assert!(frame(" /steer ").unwrap_err().contains("needs text"));
        for bad in ["/model", "/model --list", "/model -x"] {
            assert!(frame(bad).unwrap_err().contains("model name"), "{bad:?}");
        }
        let long = format!("/model {}", "m".repeat(129));
        let breaks = ['\r', '\u{b}', '\u{c}', '\u{85}', '\u{2028}', '\u{2029}'];
        let pasted = breaks.map(|c| [format!("/model{c}opus"), format!("/model a{c}b")]);
        let other = ["/model a\u{7}b".into(), "/model a\tb".into(), long];
        for bad in pasted.iter().flatten().chain(&other) {
            let why = frame(bad).unwrap_err();
            assert!(
                why.contains("one name of at most 128 bytes"),
                "{bad:?}: {why}"
            );
        }
    }

    /// Before `process_start` only a command chela may announce is worth sending again.
    #[cfg(unix)]
    #[test]
    fn before_the_start_only_what_may_come_is_put_off() {
        let frame = |line: &str| frame_for(line, &[], None).map_err(|e| e.to_string());
        for line in [
            "/model",
            "/model --list",
            "/tasks list",
            "/compact",
            "/proposals",
        ] {
            assert!(
                frame(line).unwrap_err().contains("still starting"),
                "{line}"
            );
        }
        for line in ["/queue", "/", "/Status"] {
            assert!(frame(line).unwrap_err().ends_with(NOT_HERE), "{line}");
        }
        for line in ["/model opus", "/nope", "/steer x"] {
            assert!(frame(line).is_ok(), "{line}");
        }
    }

    /// chela#609: a command chela announced has a frame; one it did not stays refused, and a model
    /// name stays `set_model`.
    #[cfg(unix)]
    #[test]
    fn an_announced_command_becomes_a_command_frame() {
        let commands = ["status", "model", "tasks"].map(String::from);
        let frame = |line: &str| frame_with(line, &commands);
        let command = |name, args| Ok(json!({"type": "command", "name": name, "args": args}));
        assert_eq!(frame(" /status "), command("status", ""));
        assert_eq!(frame("/tasks  show 1"), command("tasks", "show 1"));
        assert_eq!(frame("/model"), command("model", ""));
        assert_eq!(frame("/model --list"), command("model", "--list"));
        let set = json!({"type": "set_model", "model": "opus"});
        assert_eq!(frame("/model opus"), Ok(set));
        for (line, given) in [("/model -x", "-x"), ("/model  --list x", "--list x")] {
            let why =
                format!("unknown option `{given}` — use /model, /model --list, or /model <name>");
            assert_eq!(frame(line), Err(why));
        }
        for line in ["/bg", "/Status", "/compact", "/"] {
            assert!(frame(line).unwrap_err().ends_with(NOT_HERE), "{line}");
        }
        let text = "/status\nof the build";
        assert_eq!(frame(text), Ok(json!({"type": "prompt", "text": text})));
        let most = "x".repeat(4096);
        assert_eq!(frame(&format!("/tasks {most}")), command("tasks", &most));
        for bad in [
            &*format!("{most}x"),
            "a\rb",
            "a\u{2028}b",
            "\u{2028}approve 5",
            "a\u{85}b",
            "a\u{1b}b",
        ] {
            let why = frame(&format!("/tasks {bad}")).unwrap_err();
            assert!(why.starts_with("/tasks takes one line of at most 4096 bytes"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn typed_steer_refuses_all_line_breaks() {
        let commands = ["tasks".into()];
        for c in [
            '\n', '\r', '\u{b}', '\u{c}', '\u{85}', '\u{2028}', '\u{2029}',
        ] {
            for args in [format!("{c}left"), format!(" left{c}right")] {
                for name in ["steer", "model", "tasks"] {
                    let text = format!("/{name}{args}");
                    let frame = frame_with(&text, &commands);
                    if name == "steer" {
                        assert_eq!(
                            frame,
                            Err("/steer takes one line, without control characters".into()),
                            "{text:?}"
                        );
                    } else if c == '\n' {
                        assert_eq!(frame, Ok(json!({"type": "prompt", "text": text})));
                    } else {
                        assert!(frame.is_err(), "{text:?}: {frame:?}");
                    }
                }
            }
        }
        assert_eq!(
            frame("/steer one\n"),
            Ok(json!({"type": "steer", "text": "one"}))
        );
        let text = "/steering a\nb";
        assert_eq!(frame(text), Ok(json!({"type": "prompt", "text": text})));
    }

    /// D2: the channel comes first, the user's arguments stay whole and last, and a sandbox is
    /// added only when neither the arguments nor chela's config chose one.
    #[test]
    fn the_sandbox_is_added_only_when_none_was_chosen() {
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let on = ["--input-format", "stream-json", "--approval-channel"];
        let boxed = ["--sandbox", "workspace-write"];
        let model = ["--model", "m"];
        assert_eq!(
            args(&v(&model), false),
            v(&[&on[..], &boxed, &model].concat())
        );
        assert_eq!(args(&v(&model), true), v(&[&on[..], &model].concat()));
        for own in [
            &["--sandbox", "read-only"][..],
            &["--sandbox=read-only"],
            &["--policy", "allow-all"],
            &["--policy=p.json"],
        ] {
            assert_eq!(args(&v(own), false), v(&[&on[..], own].concat()));
        }
    }

    #[test]
    fn a_preset_in_the_config_file_counts_as_chosen() {
        let dir = std::env::temp_dir().join(format!("chela-471-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!configured(None) && !configured(Some(dir.clone())));
        for (text, want) in [
            (r#"{"sandbox":{"preset":"read-only"}}"#, true),
            (r#"{"sandbox":{}}"#, false),
            ("not json", false),
        ] {
            std::fs::write(dir.join("config.json"), text).unwrap();
            assert_eq!(configured(Some(dir.clone())), want, "{text}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A relative folder is refused, as chela does: it would be one of the work folder.
    #[test]
    fn a_relative_config_folder_is_not_read() {
        let dir = |p: &str| Some(std::env::temp_dir().join(p));
        let rel = || Some(PathBuf::from("rel"));
        assert_eq!(config_home(rel(), dir("h")), None);
        assert_eq!(config_home(None, rel()), None);
        assert_eq!(config_home(dir("c"), dir("h")), dir("c"));
        assert_eq!(config_home(None, dir("h")), dir("h/.chela"));
        assert_eq!(config_home(None, None), None);
    }

    /// chela#609: only a valid signature with hardened runtime and no entitlement, on a program
    /// that was never debugged. Everything else is refused, with the reason and the way out.
    #[test]
    fn only_a_hardened_signature_may_hold_the_key() {
        const GOOD: u32 = 0x0001_0001; // CS_RUNTIME | CS_VALID
        assert_eq!(signed(Some(GOOD), true), Ok(()));
        assert_eq!(signed(Some(GOOD | 0x2000_0002), true), Ok(()), "ad hoc");
        for (flags, bare, why) in [
            (None, true, "could not be read"),
            (Some(0), true, "not valid"),
            (Some(0x0001_0000), true, "not valid"),
            (Some(0x0002_0003), true, "not signed with hardened runtime"),
            (Some(GOOD | 0x4), true, "signed with entitlements"),
            (Some(GOOD), false, "signed with entitlements"),
            (Some(GOOD | 0x1000_0000), true, "has been debugged"),
        ] {
            let said = signed(flags, bare).unwrap_err();
            assert!(said.contains(why), "{flags:?}: {said}");
            assert!(said.contains("codesign -f -s - -o runtime"), "{said}");
        }
    }

    /// chela#609: this test program is a plain build, so the real check refuses it: no key.
    #[cfg(target_os = "macos")]
    #[test]
    fn on_macos_a_plain_build_gets_no_key() {
        let why = Wire::open().err().unwrap().to_string();
        assert!(why.contains("not signed with hardened runtime"), "{why}");
    }

    /// D4: on another system the channel says why it is off, and no key is made.
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    #[test]
    fn elsewhere_the_channel_does_not_open() {
        let why = Wire::open().err().unwrap().to_string();
        assert_eq!(why, "it works only on Linux and macOS");
    }

    /// On Linux the key is made in a process that is no longer dumpable.
    #[cfg(target_os = "linux")]
    #[test]
    fn on_linux_the_process_is_not_dumpable_once_the_key_exists() {
        assert!(Wire::open().is_ok());
        // SAFETY: PR_GET_DUMPABLE takes no argument and returns the flag.
        assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE) }, 0);
    }
}
