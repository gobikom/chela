//! chela#44 round 3b (review A I2): rows where origin/main's later rules masked an auth
//! header's tail after a `password` quoted value (display_safe, one_line_safe, separated);
//! rule A must keep that mask. (`display`/`display_json` show the tail on main too.)
//! Only the public sink API, so the file also builds on older heads for a red run.

use chela_context::redactor::SecretRedactor;
use std::collections::HashMap;

#[test]
fn a44_r3b_password_then_header_tail_stays_masked() {
    let r = SecretRedactor::new(&HashMap::new());
    for (text, secret) in [
        (
            "password\":\" \"Authorization=\"{\"hunter2SECRET",
            "hunter2SECRET",
        ),
        (
            "\"password\":\"abc \"Authorization=\"Bearer {\"TAILSECRET",
            "TAILSECRET",
        ),
        (
            "password\":\" \"Proxy-Authorization=\"{\"hunter2SECRET",
            "hunter2SECRET",
        ),
        // Round 3c (review B delta I): a backslash anywhere before.
        ("\\passwd\":\" \"Authorization=\"{\"SECRETVAL", "SECRETVAL"),
        (
            "{\"a\":\"\\n\",\"password\":\" \"Authorization=\"{\"SECRETVAL",
            "SECRETVAL",
        ),
        (
            "x\\y password\":\" \"Proxy-Authorization=\"{\"SECRETVAL",
            "SECRETVAL",
        ),
        // Review A delta I: a Windows path before, a trailing ` \`.
        (
            "C:\\dir password\":\" \"Authorization=\"{\"hunter2SECRET",
            "hunter2SECRET",
        ),
        (
            "password\":\" \"Authorization=\"{\"hunter2SECRET \\",
            "hunter2SECRET",
        ),
    ] {
        for (name, out) in [
            ("display_safe", r.display_safe(text)),
            ("one_line_safe", r.one_line_safe(text)),
            ("separated", r.redact_separated(text)),
        ] {
            assert!(!out.contains(secret), "{name} {text:?} -> {out:?}");
        }
    }
}
