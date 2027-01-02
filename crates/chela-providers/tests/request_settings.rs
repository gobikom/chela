//! chela#24: reasoning effort and verbosity on the wire. One test, in its own binary,
//! because it changes the process environment.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc::{channel, Receiver};

use chela_providers::responses_api::{ResponsesApiClient, ResponsesApiRequest, ResponsesFlavor};
use chela_providers::secret::Credential;
use serde_json::{json, Value};

const EFFORT: &str = "CHELA_REASONING_EFFORT";
const VERBOSITY: &str = "CHELA_VERBOSITY";

/// A loopback endpoint that completes every request and reports each body.
fn server() -> (String, Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/responses", listener.local_addr().expect("addr"));
    let (send, receive) = channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.expect("accept");
            let mut request = Vec::new();
            let mut chunk = [0_u8; 4096];
            let body = loop {
                let read = stream.read(&mut chunk).expect("read");
                assert!(read > 0, "request cut");
                request.extend_from_slice(&chunk[..read]);
                let text = String::from_utf8_lossy(&request);
                let Some((head, body)) = text.split_once("\r\n\r\n") else {
                    continue;
                };
                let length: usize = head
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, value)| value.trim().parse().ok())
                    .expect("content-length");
                if body.len() >= length {
                    break body.to_owned();
                }
            };
            send.send(body).expect("report");
            let reply = "data: {\"type\":\"response.completed\",\"response\":{}}\n\n";
            write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                 content-length: {}\r\nconnection: close\r\n\r\n{reply}",
                reply.len()
            )
            .expect("reply");
        }
    });
    (url, receive)
}

fn set(name: &str, value: Option<&str>) {
    match value {
        Some(value) => std::env::set_var(name, value),
        None => std::env::remove_var(name),
    }
}

fn client(flavor: &ResponsesFlavor, url: &str) -> ResponsesApiClient {
    ResponsesApiClient::new(Credential::new("fake-token"), "acct".to_string())
        .with_flavor(flavor.clone())
        .with_base_url(url)
}

fn request(model: &str) -> ResponsesApiRequest {
    ResponsesApiRequest {
        model: model.to_string(),
        input: vec![json!({"role": "user", "content": "hi"})],
        tools: vec![],
        prompt_cache_key: "k".to_string(),
    }
}

#[tokio::test]
async fn request_settings_on_the_wire() {
    std::env::set_var("NO_PROXY", "127.0.0.1");
    let (url, bodies) = server();
    let codex = ResponsesFlavor::Codex;
    let openai = ResponsesFlavor::OpenAI {
        max_output_tokens: 100,
    };
    let grok = ResponsesFlavor::Grok {
        version: "1.2.3".to_string(),
    };

    // (effort env, verbosity env, flavor, model, sent effort, sent verbosity)
    type Case<'a> = (
        Option<&'a str>,
        Option<&'a str>,
        &'a ResponsesFlavor,
        &'a str,
        Option<&'a str>,
        Option<&'a str>,
    );
    let low = Some("low");
    let mut cases: Vec<Case> = vec![
        (None, None, &codex, "chatgpt-codex/gpt-6.1-sol", low, low),
        (None, None, &codex, "chatgpt-codex/gpt-6.2-sol", low, low),
        (None, None, &openai, "gpt-6.1-terra", low, low),
        (Some(""), Some(" "), &openai, "gpt-6.2-sol", low, low),
        (None, None, &codex, "chatgpt-codex/gpt-5.5", None, None),
        (None, None, &codex, "chatgpt-codex/gpt-6-astra", None, None),
        (None, None, &openai, "gpt-5.6-sol", None, None),
        (
            Some("default"),
            Some("default"),
            &codex,
            "chatgpt-codex/gpt-6.1-sol",
            None,
            None,
        ),
        (
            Some("high"),
            None,
            &codex,
            "chatgpt-codex/gpt-6.1-sol",
            Some("high"),
            low,
        ),
        (
            None,
            Some("medium"),
            &openai,
            "gpt-5.5",
            None,
            Some("medium"),
        ),
        (
            Some("low"),
            Some("high"),
            &codex,
            "chatgpt-codex/gpt-5.5",
            low,
            Some("high"),
        ),
        (
            Some("xhigh"),
            Some("low"),
            &openai,
            "gpt-5.5",
            Some("xhigh"),
            low,
        ),
        (None, None, &grok, "grok-sub/grok-4.7", None, None),
        (
            Some("high"),
            Some("high"),
            &grok,
            "grok-sub/grok-4.7",
            None,
            None,
        ),
        (
            Some("loud"),
            Some("loud"),
            &grok,
            "grok-sub/grok-4.7",
            None,
            None,
        ),
    ];
    for effort in ["medium", "max"] {
        cases.push((
            Some(effort),
            None,
            &codex,
            "chatgpt-codex/gpt-5.5",
            Some(effort),
            None,
        ));
    }
    for (effort_env, verbosity_env, flavor, model, effort, verbosity) in cases {
        set(EFFORT, effort_env);
        set(VERBOSITY, verbosity_env);
        let case = format!("{effort_env:?} {verbosity_env:?} {model}");
        client(flavor, &url)
            .stream(&request(model))
            .await
            .unwrap_or_else(|error| panic!("{case}: {error}"));
        let sent = bodies.recv().expect("body");
        let body: Value = serde_json::from_str(&sent).expect("json");
        assert_eq!(
            body.get("reasoning"),
            effort.map(|effort| json!({ "effort": effort })).as_ref(),
            "{case}"
        );
        assert_eq!(
            body.get("text"),
            verbosity
                .map(|value| json!({ "verbosity": value }))
                .as_ref(),
            "{case}"
        );
        // Without the fields the subscription body is byte for byte what it was.
        if effort.is_none() && verbosity.is_none() && *flavor != openai {
            let wire = model.split_once('/').map_or(model, |(_, id)| id);
            let before = format!(
                "{{\"input\":[{{\"content\":\"hi\",\"role\":\"user\"}}],\"model\":\"{wire}\",\
                 \"prompt_cache_key\":\"k\",\"store\":false,\"stream\":true}}"
            );
            assert_eq!(sent, before, "{case}");
        }
    }

    // An invalid value fails before any request, and is not repeated.
    for (name, value) in [
        (EFFORT, "minimal"),
        (EFFORT, "LOW"),
        (VERBOSITY, "max"),
        (VERBOSITY, "sk-pasted-secret"),
    ] {
        set(EFFORT, None);
        set(VERBOSITY, None);
        set(name, Some(value));
        for flavor in [&codex, &openai] {
            let error = client(flavor, &url)
                .stream(&request("gpt-5.5"))
                .await
                .expect_err(value);
            let text = error.to_string();
            assert!(text.contains(name) && !text.contains(value), "{text}");
            assert!(!error.is_retryable() && !error.is_auth_failure(), "{text}");
        }
    }
    assert!(bodies.try_recv().is_err(), "a refused value sent a request");
}
