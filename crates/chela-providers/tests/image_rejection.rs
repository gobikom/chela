//! chela#10: a provider that refuses an image must not leave the session stuck.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use chela_context::session::{ImageMediaType, ToolImage};
use chela_context::{ContentBlock, ConversationMessage};
use chela_kernel::AssistantEvent;
use chela_providers::openai::{messages_to_openai_with_images, OpenAIChatRequest, OpenAIClient};
use chela_providers::secret::Credential;

const OK: (&str, &str) = (
    "200 OK",
    "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
);
const BAD_IMAGE: (&str, &str) = (
    "400 Bad Request",
    "{\"error\":{\"message\":\"Invalid image.\",\"code\":\"image_parse_error\"}}",
);
const TOO_LONG: (&str, &str) = (
    "400 Bad Request",
    "{\"error\":{\"message\":\"maximum context length exceeded\"}}",
);

/// Answers one request per reply, in order, and keeps each request body.
fn serve(replies: Vec<(&'static str, &'static str)>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&bodies);
    std::thread::spawn(move || {
        for (status, payload) in replies {
            let (conn, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(conn);
            let mut len = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = value.trim().parse().unwrap();
                }
                if line == "\r\n" {
                    break;
                }
            }
            let mut body = vec![0; len];
            reader.read_exact(&mut body).unwrap();
            seen.lock().unwrap().push(String::from_utf8(body).unwrap());
            write!(
                reader.get_mut(),
                "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{payload}",
                payload.len()
            )
            .unwrap();
        }
    });
    (url, bodies)
}

/// A history with one tool image per entry of `images` (base64 of 3 bytes each).
fn request(images: &[&str]) -> OpenAIChatRequest {
    let mut messages = Vec::new();
    for (i, data) in images.iter().enumerate() {
        let id = format!("t{i}");
        messages.push(ConversationMessage::assistant(vec![
            ContentBlock::ToolUse {
                id: id.clone(),
                name: "shot".into(),
                input: "{}".into(),
            },
        ]));
        let mut result = ConversationMessage::tool_result(id, "shot", "x", false);
        result.attach_tool_images(vec![ToolImage::new(
            ImageMediaType::Png,
            (*data).to_string(),
            3,
        )
        .unwrap()]);
        messages.push(result);
    }
    OpenAIChatRequest {
        model: "gpt-4o".into(),
        messages: messages_to_openai_with_images(None, &messages, None, false, true),
        tools: None,
        max_tokens: None,
        max_completion_tokens: None,
        stream: true,
        stream_options: None,
        thinking: None,
    }
}

fn send(
    client: &OpenAIClient,
    images: &[&str],
) -> Result<Vec<AssistantEvent>, chela_providers::error::ApiError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(client.stream_chat(&request(images)))
        .map(|(events, _)| events)
}

fn client(url: String) -> OpenAIClient {
    OpenAIClient::new(Credential::new("k".to_string())).with_base_url(url)
}

#[test]
fn a_refused_image_is_retried_without_and_not_sent_again() {
    let (url, bodies) = serve(vec![BAD_IMAGE, OK, OK]);
    let client = client(url);
    let events = send(&client, &["AAAA"]).expect("the retry answers");
    assert!(matches!(&events[0], AssistantEvent::ProviderWarning(w) if w.contains("image")));
    send(&client, &["AAAA", "BBBB"]).expect("the next turn");
    let bodies = bodies.lock().unwrap();
    assert_eq!(bodies.len(), 3, "the next turn needs no retry");
    assert!(bodies[0].contains("base64,AAAA"));
    assert!(!bodies[1].contains("base64,") && bodies[1].contains("the provider refused it"));
    assert!(!bodies[2].contains("base64,AAAA"), "{}", bodies[2]);
    assert!(
        bodies[2].contains("base64,BBBB"),
        "a new image is still sent"
    );
}

#[test]
fn another_400_and_a_request_without_images_are_not_retried() {
    for (reply, images) in [(TOO_LONG, &["AAAA"][..]), (BAD_IMAGE, &[][..])] {
        let (url, bodies) = serve(vec![reply, OK]);
        send(&client(url), images).expect_err("the refusal reaches the caller");
        assert_eq!(bodies.lock().unwrap().len(), 1);
    }
}

#[test]
fn a_failed_retry_keeps_the_images() {
    let (url, bodies) = serve(vec![BAD_IMAGE, TOO_LONG, OK]);
    let client = client(url);
    send(&client, &["AAAA"]).expect_err("the retry's error");
    send(&client, &["AAAA"]).expect("later");
    assert!(bodies.lock().unwrap()[2].contains("base64,AAAA"));
}

#[test]
fn a_refusal_is_remembered_for_its_model_only() {
    let (url, bodies) = serve(vec![BAD_IMAGE, OK, OK]);
    let client = client(url);
    send(&client, &["AAAA"]).expect("the retry answers");
    let mut other = request(&["AAAA"]);
    other.model = "another-model".into();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(client.stream_chat(&other))
        .expect("the other model");
    assert!(bodies.lock().unwrap()[2].contains("base64,AAAA"));
}
