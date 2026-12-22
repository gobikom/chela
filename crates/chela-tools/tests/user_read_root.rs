//! chela#1433: the user's `read_file` and chela#1330's prompt attachments through the
//! executor are confined to the session root pinned at start. Its own test binary on
//! purpose: the root pin is process-wide and taken once, so this binary is the one
//! place a test can observe "before the pin", pin, and then swap the root, in that order.
#![cfg(unix)]

use chela_kernel::{
    ApiClient, ApiRequest, ConversationRuntime, RuntimeError, StreamOutcome, ToolExecutor as _,
    TurnObserver,
};
use chela_tools::{install_read_pin, install_session_root, ChelaToolExecutor, ReadPin};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

/// The old (pinned) and new root paths each carry one of these; neither may reach the
/// client in a refusal, an event or an error (chela#1433 r1 I2).
const OLD_MARK: &str = "OLDMARK7731";
const NEW_MARK: &str = "NEWMARK7731";

struct NoModel;
impl ApiClient for NoModel {
    fn stream(&mut self, _request: ApiRequest) -> Result<StreamOutcome, RuntimeError> {
        Err(RuntimeError::new("no model in this test"))
    }
}

/// Every string the runtime reports for a user read.
struct Everything(Rc<RefCell<Vec<String>>>);
impl TurnObserver for Everything {
    fn on_policy_evaluated(
        &mut self,
        tool: &str,
        verdict: &str,
        policy_id: &str,
        reason: Option<&str>,
        summary: Option<&str>,
    ) {
        self.0.borrow_mut().push(format!(
            "evaluated {tool} {verdict} {policy_id} {reason:?} {summary:?}"
        ));
    }
    fn on_policy_block(&mut self, policy_id: &str, reason: &str) {
        self.0
            .borrow_mut()
            .push(format!("block {policy_id} {reason}"));
    }
}

fn rule(executor: &mut ChelaToolExecutor, path: &str) -> String {
    match executor.read_user_file(path, None, &mut |_| Ok(())) {
        Ok(read) => format!("ok:{}", read.content),
        Err(refusal) => refusal.policy_id,
    }
}

/// chela#1330: a prompt attachment through the executor, as a rule or the block.
fn attach(executor: &mut ChelaToolExecutor, path: &str) -> String {
    match executor.prompt_attachments(&[path.to_string()], &mut |_| Ok(())) {
        Ok(block) => format!("ok:{}", block.text),
        Err(refusal) => refusal.policy_id,
    }
}

fn scanning(value: &str) -> ChelaToolExecutor {
    let secrets = if value.is_empty() {
        HashMap::new()
    } else {
        HashMap::from([("K".to_string(), value.to_string())])
    };
    ChelaToolExecutor::new().with_redactor(chela_context::redactor::SecretRedactor::new(&secrets))
}

/// T5: no pin, `root_unpinned`. T7: once pinned, a file the session wrote is served
/// through the executor and the #491 scan still runs. T4: after the root is renamed
/// and a new directory takes its name, the read refuses `root_changed` and nothing of
/// the stand-in is served, and (r1 I2) neither root path reaches the refusal or any
/// event. Mutant: the executor reads `current_dir()` per read (the
/// stand-in's bytes come back).
#[test]
fn a_user_read_is_confined_to_the_pinned_session_root() {
    let base = std::env::temp_dir().join(format!("chela-1433-root-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let ws = base.join(format!("ws-{OLD_MARK}"));
    std::fs::create_dir_all(&ws).expect("workspace");
    let ws = ws.canonicalize().expect("canonical workspace");
    std::env::set_current_dir(&ws).expect("cwd");

    let mut executor = scanning("");
    assert_eq!(rule(&mut executor, "public.txt"), "read_file.root_unpinned");
    assert_eq!(
        attach(&mut executor, "public.txt"),
        "attachment.root_unpinned"
    );

    assert!(
        install_session_root().expect("pin"),
        "the first pin is taken"
    );
    assert!(
        !install_session_root().expect("pin"),
        "only the first pin counts"
    );
    assert!(install_read_pin(ReadPin::NotARepo));

    let write = serde_json::json!({ "path": ws.join("public.txt"), "content": "hello\n" });
    executor
        .execute("write_file", &write.to_string())
        .expect("write_file");
    assert_eq!(rule(&mut executor, "public.txt"), "ok:hello\n");
    assert_eq!(
        rule(&mut scanning("hello"), "public.txt"),
        "read_file.secret_content"
    );
    assert_eq!(
        attach(&mut executor, "public.txt"),
        "ok:\n\n[attachment 1/1: public.txt, 6 bytes]\nhello\n\n[end attachment 1/1]"
    );
    assert_eq!(
        attach(&mut scanning("hello"), "public.txt"),
        "attachment.secret_content"
    );

    // chela#73 r2: attachments go through the SAME N2 gate as `read_file`. Files that
    // were not written through the session (so, here, not admitted) are left out with
    // a content-free note; the sibling the session wrote is still inlined; an alias of
    // a denied file is denied. Mutant: skip `admit` for attachments.
    for (name, body) in [
        (".env.local", "ENVLOCAL-SENTINEL"),
        (".npmrc", "NPMRC-SENTINEL"),
        ("id_rsa", "IDRSA-SENTINEL"),
        ("main.tfstate", "TFSTATE-SENTINEL"),
    ] {
        std::fs::write(ws.join(name), body).expect("plant");
        assert_eq!(
            rule(&mut executor, name),
            "read_file.not_admitted",
            "{name}"
        );
    }
    std::os::unix::fs::symlink(ws.join(".env.local"), ws.join("link.txt")).expect("symlink");
    std::fs::hard_link(ws.join("id_rsa"), ws.join("alias.txt")).expect("hard link");
    let paths: Vec<String> = [
        ".env.local",
        ".npmrc",
        "id_rsa",
        "main.tfstate",
        "./.env.local",
        "alias.txt",
        "public.txt",
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    let seen_gate = Rc::new(RefCell::new(Vec::new()));
    let mut runtime = ConversationRuntime::new(
        chela_context::Session::new(),
        NoModel,
        scanning(""),
        Box::new(chela_policy::AllowAllPolicy) as Box<dyn chela_policy::PolicyEngine>,
        vec!["system".to_string()],
    )
    .with_observer(Box::new(Everything(Rc::clone(&seen_gate))));
    let block = runtime
        .prompt_attachments(&paths)
        .expect("denials do not refuse");
    for sentinel in ["ENVLOCAL", "NPMRC", "IDRSA", "TFSTATE"] {
        assert!(!block.text.contains(sentinel), "{}", block.text);
        assert!(!format!("{:?}", block.denied).contains(sentinel));
        assert!(!seen_gate.borrow().join("\n").contains(sentinel));
    }
    assert!(
        block.text.contains("\nhello\n"),
        "the allowed sibling is inlined"
    );
    assert_eq!(block.denied.len(), 6, "{:?}", block.denied);
    assert!(block
        .denied
        .iter()
        .all(|d| d.policy_id == "attachment.not_admitted"));
    assert!(
        seen_gate
            .borrow()
            .iter()
            .any(|e| e.starts_with("block attachment.not_admitted")),
        "the gate's denial is a policy block: {:?}",
        seen_gate.borrow()
    );
    assert_eq!(attach(&mut executor, "link.txt"), "attachment.symlink");

    std::fs::rename(&ws, base.join(format!("away-{NEW_MARK}"))).expect("rename the root");
    std::fs::create_dir_all(&ws).expect("stand-in root");
    std::fs::write(ws.join("public.txt"), "stand-in\n").expect("stand-in file");
    std::env::set_current_dir(&ws).expect("cwd into the stand-in");
    assert_eq!(rule(&mut executor, "public.txt"), "read_file.root_changed");
    // chela#1330: an attachment is confined to the same pin, never the cwd as it is now.
    assert_eq!(
        attach(&mut executor, "public.txt"),
        "attachment.root_changed"
    );

    // r1 I2: through the runtime, the refusal and every event name neither the pinned
    // path nor the path the root moved to; the refusal is still a policy block.
    let seen = Rc::new(RefCell::new(Vec::new()));
    let mut runtime = ConversationRuntime::new(
        chela_context::Session::new(),
        NoModel,
        scanning(""),
        Box::new(chela_policy::AllowAllPolicy) as Box<dyn chela_policy::PolicyEngine>,
        vec!["system".to_string()],
    )
    .with_observer(Box::new(Everything(Rc::clone(&seen))));
    let refusal = runtime
        .read_user_file("public.txt", None)
        .expect_err("refused");
    let mut out = seen.borrow().clone();
    out.push(format!("{refusal:?}"));
    assert_eq!(refusal.policy_id, "read_file.root_changed");
    assert!(
        out.iter()
            .any(|e| e.starts_with("block read_file.root_changed")),
        "{out:?}"
    );
    for line in &out {
        assert!(
            !line.contains(OLD_MARK) && !line.contains(NEW_MARK),
            "a root path reached the client: {line}"
        );
    }

    std::env::set_current_dir(std::env::temp_dir()).expect("leave");
    let _ = std::fs::remove_dir_all(&base);
}
