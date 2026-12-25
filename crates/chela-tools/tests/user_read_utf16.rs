//! chela#157 138.6: the user's `read_file` and the prompt attachments scan their text with
//! the NUL-aware check, so an ASCII secret written as BOM-less UTF-16 (valid UTF-8, a NUL
//! beside every letter) is refused like a plain one. Its own test binary: the session root
//! and the read pin are process-wide and taken once, so every test here shares one setup.
#![cfg(unix)]

use chela_kernel::ToolExecutor as _;
use chela_tools::{install_read_pin, install_session_root, ChelaToolExecutor, ReadPin};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::OnceLock;

const SECRET: &str = "sekritvalue123456";

/// One workspace, made the cwd and pinned as the session root once for the binary.
fn workspace() -> &'static PathBuf {
    static WS: OnceLock<PathBuf> = OnceLock::new();
    WS.get_or_init(|| {
        let ws = std::env::temp_dir().join(format!("chela-157-utf16-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&ws);
        std::fs::create_dir_all(&ws).expect("workspace");
        let ws = ws.canonicalize().expect("canonical workspace");
        std::env::set_current_dir(&ws).expect("cwd");
        assert!(
            install_session_root().expect("pin"),
            "the first pin is taken"
        );
        assert!(install_read_pin(ReadPin::NotARepo));
        ws
    })
}

fn scanning(value: &str) -> ChelaToolExecutor {
    let secrets = HashMap::from([("K".to_string(), value.to_string())]);
    ChelaToolExecutor::new().with_redactor(chela_context::redactor::SecretRedactor::new(&secrets))
}

fn utf16(text: &str, big_endian: bool) -> String {
    let bytes: Vec<u8> = text
        .encode_utf16()
        .flat_map(|u| {
            if big_endian {
                u.to_be_bytes()
            } else {
                u.to_le_bytes()
            }
        })
        .collect();
    String::from_utf8(bytes).expect("ASCII in UTF-16 is valid UTF-8")
}

/// Write `content` through the session (so the read gate admits it).
fn session_write(name: &str, content: &str) {
    let write = serde_json::json!({ "path": workspace().join(name), "content": content });
    scanning("unused-value")
        .execute("write_file", &write.to_string())
        .expect("write_file");
}

/// `read_file`: UTF-16LE and UTF-16BE copies of the secret are refused `secret_content`;
/// a clean UTF-16 file is still served. Mutant: `read_user_file` back to `contains_secret`.
#[test]
fn user_read_refuses_ascii_secret_in_bomless_utf16() {
    for (name, be) in [("read-le.txt", false), ("read-be.txt", true)] {
        session_write(name, &utf16(&format!("TOKEN={SECRET}\n"), be));
        let got = scanning(SECRET).read_user_file(name, None, &mut |_| Ok(()));
        assert_eq!(
            got.map(|r| r.content).map_err(|e| e.policy_id),
            Err("read_file.secret_content".to_string()),
            "{name}"
        );
    }
    let clean = utf16("nothing secret here\n", false);
    session_write("read-clean.txt", &clean);
    let got = scanning(SECRET).read_user_file("read-clean.txt", None, &mut |_| Ok(()));
    assert_eq!(got.map(|r| r.content).map_err(|e| e.policy_id), Ok(clean));
}

/// Attachments: a NUL in the first 8 KiB marks a file binary (not inlined), so the UTF-16
/// copy sits after an 8 KiB UTF-8 prefix, where it would be inlined. It is refused
/// `secret_content`. Mutant: `prompt_attachments` back to `contains_secret`.
#[test]
fn attachment_refuses_ascii_secret_in_bomless_utf16_after_the_sniff() {
    let prefix = "x".repeat(9000) + "\n";
    for (name, be) in [("attach-le.txt", false), ("attach-be.txt", true)] {
        session_write(
            name,
            &format!("{prefix}{}", utf16(&format!("TOKEN={SECRET}\n"), be)),
        );
        let got = scanning(SECRET).prompt_attachments(&[name.to_string()], &mut |_| Ok(()));
        assert_eq!(
            got.map(|b| b.text).map_err(|e| e.policy_id),
            Err("attachment.secret_content".to_string()),
            "{name}"
        );
    }
    // The same file with a clean UTF-16 tail is inlined.
    session_write(
        "attach-clean.txt",
        &format!("{prefix}{}", utf16("clean tail\n", false)),
    );
    let got =
        scanning(SECRET).prompt_attachments(&["attach-clean.txt".to_string()], &mut |_| Ok(()));
    let text = got
        .map(|b| b.text)
        .map_err(|e| e.policy_id)
        .expect("inlined");
    assert!(text.contains("[attachment 1/1: attach-clean.txt"), "{text}");
    assert!(!text.contains("binary"), "{text}");
}

/// chela#157 r546b I1 (the reviewer's case): a 1500-char configured value (> 514 bytes)
/// in UTF-16LE across the attachment read limit (98 600 bytes of prefix, budget 100 000).
/// The window past the cut must cover the value's UTF-16 length (2x its bytes), or the scan
/// sees only a prefix and up to ~700 chars of it are inlined. The plain UTF-8 placement is
/// the control. Mutant: `max_value_len` back to the plain length.
#[test]
fn attachment_refuses_long_utf16_secret_across_the_read_limit() {
    let mut s = 0x2545_u64;
    let long: String = (0..1500)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (b'a' + (s % 26) as u8) as char
        })
        .collect();
    let prefix = "x".repeat(98_600);
    for (name, body) in [
        ("long-le.txt", utf16(&long, false)),
        ("long-be.txt", utf16(&long, true)),
        ("long-utf8.txt", long.clone()),
    ] {
        session_write(name, &format!("{prefix}{body}{}", "y".repeat(5000)));
        let got = scanning(&long).prompt_attachments(&[name.to_string()], &mut |_| Ok(()));
        assert_eq!(
            got.map(|b| b.text.len()).map_err(|e| e.policy_id),
            Err("attachment.secret_content".to_string()),
            "{name}"
        );
    }
}
