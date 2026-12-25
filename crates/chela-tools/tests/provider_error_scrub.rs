//! chela#464: `ApiError`'s `Display` shortens a JSON error body to its message before the
//! wire scrub sees it. This holds the two together: the shortened text never shows a key
//! that the scrub hid in the whole body.

/// chela#464, canary: over generated bodies, no part of a key-shaped word is visible after
/// the wire scrub in the new text that was masked in the old one (the whole body).
#[test]
fn a_shortened_error_message_never_shows_a_key_the_full_body_hid() {
    const SEED: u64 = 0x5EED_0464_C0FF_EE01;
    const CASES: usize = 1500;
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
    let (mut leaks, mut shortened, mut key_kept) = (0, 0, 0);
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
        message.push_str(&key);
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
        let new = chela_transport::scrub::scrub_one_line(&error.to_string());
        let old = chela_transport::scrub::scrub_one_line(&format!(
            "codex returned 400 Bad Request: {body}"
        ));
        shortened += usize::from(!error.to_string().contains("{\""));
        key_kept += usize::from(error.to_string().contains(&key));
        let visible = |text: &str| {
            secret
                .as_bytes()
                .windows(8)
                .any(|w| text.contains(std::str::from_utf8(w).expect("ascii")))
        };
        assert!(
            !visible(&old),
            "case {case}: the old text showed the key: {old}"
        );
        if visible(&new) {
            leaks += 1;
            eprintln!("case {case} leaks: {new}");
        }
    }
    eprintln!("canary seed={SEED:#x} cases={CASES} shortened={shortened} key_kept={key_kept} leaks={leaks}");
    assert_eq!(leaks, 0, "seed {SEED:#x}");
    assert!(
        shortened == CASES && key_kept > 100 && key_kept < CASES - 100,
        "{shortened} {key_kept}"
    );
}

fn reqwest_status() -> reqwest::StatusCode {
    reqwest::StatusCode::BAD_REQUEST
}
