//! chela#464: `ApiError`'s `Display` shows the message of a JSON error body in place of the
//! body. This holds it to the scrub the wire applies: the new text never leaves more of a key
//! readable than the scrub left readable in the whole body, as it was shown before.

/// Canary, seeded: a key at a random place around the 300-character cut, in some cases split
/// by a character a server could put there (a line break, a tab, NUL, ESC, zero-width, bidi,
/// soft hyphen), under each of the three field names.
#[test]
fn a_shortened_error_message_never_shows_a_key_the_full_body_hid() {
    const SEED: u64 = 0x5EED_0464_C0FF_EE01;
    const CASES: usize = 600;
    let mut state = SEED;
    let mut next = move |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % n as u64) as usize
    };
    const ALNUM: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    const GAPS: [&str; 8] = [
        " ",
        "\n",
        "\r\n",
        "\t",
        "\u{1b}[2J",
        "\u{0}",
        "\u{85} ",
        "  ",
    ];
    // Inside the key: nothing, or a character a server could put there to break its shape.
    const SPLITS: [&str; 12] = [
        "", "", "", "\u{200b}", "\u{ad}", "\u{0}", "\u{202e}", "\u{feff}", "\u{1b}", "\n", "\t",
        " ",
    ];
    let (mut leaks, mut shortened, mut old_shown, mut new_shown) = (0, 0, 0, 0);
    for case in 0..CASES {
        let secret: String = (0..32).map(|_| ALNUM[next(ALNUM.len())] as char).collect();
        let key = format!("sk-ant-api03-{secret}");
        // The key lands before, across or after the 300-character cut.
        let mut message = String::new();
        let lead = 200 + next(140);
        while message.chars().count() < lead {
            message.push_str(&"w".repeat(1 + next(9)));
            message.push_str(GAPS[next(GAPS.len())]);
        }
        let at = 13 + next(secret.len());
        message.push_str(&format!(
            "{}{}{}",
            &key[..at],
            SPLITS[next(SPLITS.len())],
            &key[at..]
        ));
        message.push_str(GAPS[next(GAPS.len())]);
        message.push_str(&"tail ".repeat(next(80)));
        let body = match next(3) {
            0 => serde_json::json!({"error": {"message": message}}),
            1 => serde_json::json!({"detail": message}),
            _ => serde_json::json!({"message": message, "error": {"code": "x"}}),
        }
        .to_string();
        let error = chela_providers::ApiError::Api {
            status: reqwest_status(),
            error_type: None,
            message: Some(body.clone()),
            body: body.clone(),
            retryable: false,
            provider: Some("codex".to_string()),
            rate_limit: Box::default(),
        };
        // What a person is shown: the text itself, and the text after the wire scrub.
        let shown = error.to_string();
        let new = chela_transport::scrub::scrub_one_line(&shown);
        let old = chela_transport::scrub::scrub_one_line(&format!(
            "codex returned 400 Bad Request: {body}"
        ));
        shortened += usize::from(!shown.contains("{\""));
        let visible = |text: &str| {
            let windows = secret.as_bytes().windows(8);
            windows
                .filter(|w| text.contains(std::str::from_utf8(w).expect("ascii")))
                .count()
        };
        let (was, now) = (visible(&old), visible(&new).max(visible(&shown)));
        old_shown += usize::from(was > 0);
        new_shown += usize::from(now > 0);
        // More of the key readable than before is a leak; less or the same is not.
        if now > was {
            leaks += 1;
            eprintln!("case {case} leaks ({was} -> {now}): {shown:?}");
        }
    }
    eprintln!(
        "canary seed={SEED:#x} cases={CASES} shortened={shortened} \
         key_readable_old={old_shown} key_readable_new={new_shown} leaks={leaks}"
    );
    assert_eq!(leaks, 0, "seed {SEED:#x}");
    assert_eq!(shortened, CASES);
}

fn reqwest_status() -> reqwest::StatusCode {
    reqwest::StatusCode::BAD_REQUEST
}
