//! The signed channel of `--answer-approvals` (chela#471, Linux only): what each line and answer
//! of the user becomes on chela's stdin. The first line is the session key (`auth_init`), then
//! every line is a frame signed with it. Only key handlers write here: nothing chela or the model
//! prints can become a frame. All of it but the key itself is built and tested on every OS.

use std::io::{Error, Result, Write};
use std::path::PathBuf;

use serde_json::{json, Value};

use crate::{events::Listed, slash};

/// The longest line chela reads (`session_spool::INPUT_LINE_MAX_BYTES`): it drops a longer one
/// without an answer, so none is sent.
const LINE_MAX: usize = 64 * 1024;
const NOT_HERE: &str =
    "is not available while approvals are answered here; restart without --answer-approvals";

/// The commands of chela's plain chat that the slash list does not name, and a bare `/`.
const MORE: [&str; 4] = ["", "queue", "proactive", "proposals"];

/// The session key as the wire uses it: chela-transport's `SessionKey`, which wipes itself.
pub trait Key {
    fn hello(&self, out: &mut dyn Write) -> Result<()>;
    fn sign(&self, frame: &Value) -> String;
}

#[cfg(any(target_os = "linux", all(test, unix)))]
impl Key for chela_transport::session_spool::input::SessionKey {
    fn hello(&self, out: &mut dyn Write) -> Result<()> {
        self.write_auth_init(out)
    }
    fn sign(&self, frame: &Value) -> String {
        chela_transport::session_spool::input::sign_frame(self, frame)
    }
}

/// The session key, made after this process stopped being dumpable: another process of the same
/// user then cannot read its memory through `/proc` or attach to it.
#[cfg(target_os = "linux")]
fn session_key() -> Result<Box<dyn Key>> {
    // SAFETY: PR_SET_DUMPABLE takes one integer and touches no memory of ours.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(Error::last_os_error());
    }
    let key = chela_transport::session_spool::input::SessionKey::generate()?;
    Ok(Box::new(key))
}

#[cfg(not(target_os = "linux"))]
fn session_key() -> Result<Box<dyn Key>> {
    Err(Error::other("it works only on Linux"))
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
}

/// Whether a line may start with `/name`, and so whether the `/` list offers it: a skill, or a
/// command that has a frame or is answered on screen.
pub fn offered(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(name, "model" | "stop" | "help" | "exit" | "quit")
        || !MORE.contains(&&*lower) && !slash::COMMANDS.iter().any(|(command, _)| *command == lower)
}

/// The frame for one line the user sent, or why there is none. `STOP` and `/stop` cancel, as in
/// the plain chat; any other chela command has no frame. A draft of several lines is a prompt.
pub fn frame_for(text: &str, skills: &[Listed]) -> Result<Value> {
    let line = text.trim();
    if matches!(line, "STOP" | "/stop") {
        return Ok(json!({"type": "interrupt"}));
    }
    let word = line.strip_prefix('/').filter(|rest| !rest.contains('\n'));
    let (name, rest) = word.map_or(("", ""), |word| {
        word.split_once(char::is_whitespace).unwrap_or((word, ""))
    });
    let rest = rest.trim();
    let named = !rest.is_empty() && !rest.starts_with('-') && rest.len() <= 128;
    if name == "model" && named && !rest.contains(char::is_control) {
        return Ok(json!({"type": "set_model", "model": rest}));
    }
    if name == "model" {
        return Err(Error::other("/model needs a model name here"));
    }
    if !rest.is_empty() && matches!(name, "stop" | "help" | "exit" | "quit") {
        return Err(Error::other(format!("/{name} takes no argument")));
    }
    if word.is_some() && !offered(name) {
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

    fn frame(text: &str) -> std::result::Result<Value, String> {
        let skills = [("deploy".to_string(), String::new(), String::new())];
        frame_for(text, &skills).map_err(|e| e.to_string())
    }

    /// D1: what each kind of line becomes, and that no other chela command has a frame.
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
                    ("model", true) => assert!(why.is_ok()),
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
        let long = format!("/model {}", "m".repeat(129));
        for bad in [
            "/model",
            "/model --list",
            "/model -x",
            "/model a\u{7}b",
            &long,
        ] {
            assert!(frame(bad).unwrap_err().contains("model name"), "{bad:?}");
        }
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

    /// D4: off Linux the channel says why it is off, and no key is made.
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn off_linux_the_channel_does_not_open() {
        let why = Wire::open().err().unwrap().to_string();
        assert_eq!(why, "it works only on Linux");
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
