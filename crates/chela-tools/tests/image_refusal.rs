//! chela#10: a provider that refuses an image must not leave the session stuck, whichever API
//! carried it. The kernel retries once without images; these tests drive it through the three
//! real runtime clients against a loopback server.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use chela_context::session::{ImageMediaType, ToolImage};
use chela_kernel::{
    ApiClient, ContentBlock, ConversationMessage, ConversationRuntime, LoopConfig,
    PermissionPolicy, Session, SkillExecution, SkillPreparer, ToolError, ToolExecutor,
    TurnObserver,
};
use chela_providers::openai::OpenAIClient;
use chela_providers::responses_api::ResponsesApiClient;
use chela_providers::{AuthSource, Credential, FallbackApiClient};
use chela_tools::{AnthropicRuntimeClient, ChatGptCodexRuntimeClient, OpenAIRuntimeClient};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Api {
    Chat,
    Anthropic,
    Codex,
}

const APIS: [Api; 3] = [Api::Chat, Api::Anthropic, Api::Codex];

const CHAT_OK: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
const CODEX_OK: &str = concat!(
    "event: response.output_text.delta\n",
    "data: {\"type\":\"response.output_text.delta\",\"delta\":\"hi\"}\n\n",
    "event: response.completed\n",
    "data: {\"type\":\"response.completed\",\"response\":{}}\n\n",
);
const ANTHROPIC_OK: &str = concat!(
    "event: message_start\n",
    "data: {\"type\":\"message_start\",\"message\":{\"id\":\"m\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"claude-sonnet-4-5\",\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{\"input_tokens\":3,\"output_tokens\":1}}}\n\n",
    "event: content_block_start\n",
    "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
    "event: content_block_delta\n",
    "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n",
    "event: content_block_stop\n",
    "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
    "event: message_delta\n",
    "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"input_tokens\":3,\"output_tokens\":2}}\n\n",
    "event: message_stop\n",
    "data: {\"type\":\"message_stop\"}\n\n",
);

/// One canned HTTP reply.
#[derive(Clone)]
struct Reply(&'static str, String);

impl Api {
    fn ok(self) -> Reply {
        let body = match self {
            Api::Chat => CHAT_OK,
            Api::Anthropic => ANTHROPIC_OK,
            Api::Codex => CODEX_OK,
        };
        Reply("200 OK", body.to_string())
    }

    /// Each API's own shape of "this image is bad".
    fn refusal(self) -> Reply {
        bad(match self {
            Api::Chat => {
                r#"{"error":{"message":"Invalid image.","type":"invalid_request_error","code":"image_parse_error"}}"#
            }
            Api::Anthropic => {
                r#"{"type":"error","error":{"type":"invalid_request_error","message":"messages.2.content.0.tool_result.content.1.image.source.base64.data: the upload is unusable"}}"#
            }
            Api::Codex => {
                r#"{"error":{"message":"Invalid value.","type":"invalid_request_error","param":"input[2].output[1].image_url","code":"invalid_value"}}"#
            }
        })
    }

    fn model(self) -> &'static str {
        match self {
            Api::Chat => "gpt-4o",
            Api::Anthropic => "claude-sonnet-4-5",
            Api::Codex => "gpt-5",
        }
    }
}

fn bad(body: &str) -> Reply {
    Reply("400 Bad Request", body.to_string())
}

/// Answers one request per reply, in order, and keeps each request body.
fn serve(replies: Vec<Reply>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&bodies);
    std::thread::spawn(move || {
        for Reply(status, payload) in replies {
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

fn client(api: Api, url: &str) -> Box<dyn ApiClient> {
    client_for(api, url, api.model())
}

fn client_for(api: Api, url: &str, model: &str) -> Box<dyn ApiClient> {
    let config = LoopConfig::default();
    let tools = BTreeSet::new();
    let key = || Credential::new("k".to_string());
    match api {
        Api::Chat => Box::new(
            OpenAIRuntimeClient::new_from_client(
                OpenAIClient::new(key()).with_base_url(url),
                model,
                config,
                tools,
            )
            .unwrap(),
        ),
        Api::Anthropic => Box::new(
            AnthropicRuntimeClient::with_auth(AuthSource::ApiKey(key()), model, config, tools)
                .unwrap()
                .with_base_url(url),
        ),
        Api::Codex => Box::new(
            ChatGptCodexRuntimeClient::new_from_client(
                ResponsesApiClient::new(key(), "acct".to_string()).with_base_url(url),
                model,
                config,
                tools,
            )
            .unwrap(),
        ),
    }
}

impl SkillPreparer for Shots {
    fn prepare_skill(&self, _: &str) -> Result<SkillExecution, ToolError> {
        Err(ToolError::new("no skills"))
    }
}

/// Every call succeeds and returns one new image.
struct Shots;

impl ToolExecutor for Shots {
    fn execute(&mut self, _: &str, _: &str) -> Result<String, ToolError> {
        Ok("x".to_string())
    }

    fn take_images(&mut self) -> Vec<ToolImage> {
        vec![ToolImage::new(ImageMediaType::Png, "BBBB".to_string(), 3).unwrap()]
    }
}

#[derive(Default)]
struct Seen {
    warnings: Vec<String>,
    provider_calls: usize,
}

struct Recorder(Arc<Mutex<Seen>>);

impl TurnObserver for Recorder {
    fn on_provider_warning(&mut self, message: &str) {
        self.0.lock().unwrap().warnings.push(message.to_string());
    }

    fn on_provider_call(
        &mut self,
        _: Option<u32>,
        _: Option<&str>,
        _: bool,
        _: Option<&chela_kernel::TokenUsage>,
        _: bool,
    ) {
        self.0.lock().unwrap().provider_calls += 1;
    }
}

/// `/model`: makes `model` the active candidate.
fn switch_to(fallback: &mut FallbackApiClient, model: &str) {
    let found = (0..4)
        .flat_map(|group| (0..4).map(move |index| (group, index)))
        .find(|&(group, index)| {
            fallback.set_active(group, index).is_ok() && fallback.active_model() == Some(model)
        });
    assert!(found.is_some(), "no candidate {model}");
}

/// A tool call whose result carries one image (`data` is base64 of 3 bytes).
fn image_exchange(session: &mut Session, id: &str, data: &str) {
    session.push(ConversationMessage::assistant(vec![
        ContentBlock::ToolUse {
            id: id.into(),
            name: "shot".into(),
            input: "{}".into(),
        },
    ]));
    let mut result = ConversationMessage::tool_result(id, "shot", "x", false);
    result.attach_tool_images(vec![ToolImage::new(
        ImageMediaType::Png,
        data.to_string(),
        3,
    )
    .unwrap()]);
    session.push(result);
}

type Runtime = ConversationRuntime<FallbackApiClient, Shots>;

fn runtime(api: Api, url: &str, images: &[&str]) -> (Runtime, Arc<Mutex<Seen>>) {
    let mut session = Session::new();
    session.push(ConversationMessage::user_text("look"));
    for (i, data) in images.iter().enumerate() {
        image_exchange(&mut session, &format!("call_{i}"), data);
    }
    let seen = Arc::new(Mutex::new(Seen::default()));
    let runtime = ConversationRuntime::new(
        session,
        // As the CLI builds it: the runtime client behind the fallback wrapper.
        FallbackApiClient::new("test".into(), client(api, url), api.model().into()),
        Shots,
        PermissionPolicy::allow_all(),
        vec!["test".to_string()],
    )
    .with_observer(Box::new(Recorder(Arc::clone(&seen))));
    (runtime, seen)
}

fn body(bodies: &Mutex<Vec<String>>, index: usize) -> String {
    bodies.lock().unwrap()[index].clone()
}

fn requests(bodies: &Mutex<Vec<String>>) -> usize {
    bodies.lock().unwrap().len()
}

fn refusal_warnings(seen: &Mutex<Seen>) -> Vec<String> {
    let seen = seen.lock().unwrap();
    seen.warnings
        .iter()
        .filter(|w| w.contains("Refusal:"))
        .cloned()
        .collect()
}

/// The control of the negative tests: this reply, with these images, is retried.
fn assert_retried(api: Api, reply: Reply, images: &[&str]) {
    let (url, bodies) = serve(vec![reply, api.ok()]);
    let (mut runtime, _) = runtime(api, &url, images);
    runtime.run_turn("go").expect("the retry answers");
    assert_eq!(requests(&bodies), 2, "{api:?}");
}

fn retried_once_and_remembered(api: Api) {
    let (url, bodies) = serve(vec![api.refusal(), api.ok(), api.ok()]);
    let (mut runtime, seen) = runtime(api, &url, &["AAAA"]);
    runtime.run_turn("go").expect("the retry answers");
    assert_eq!(requests(&bodies), 2);
    assert!(body(&bodies, 0).contains("AAAA"));
    assert!(!body(&bodies, 1).contains("AAAA"), "{}", body(&bodies, 1));
    assert!(body(&bodies, 1).contains("the provider refused it"));
    // An error status is not a billed call (chela#869 R1): only the answered one counts.
    assert_eq!(seen.lock().unwrap().provider_calls, 1);
    let warnings = refusal_warnings(&seen);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("400"), "{}", warnings[0]);

    runtime.run_turn("again").expect("the next turn");
    assert_eq!(requests(&bodies), 3, "the next turn needs no retry");
    assert!(!body(&bodies, 2).contains("AAAA"), "{}", body(&bodies, 2));
}

#[test]
fn chat_completions_refusal_is_retried_without_images() {
    retried_once_and_remembered(Api::Chat);
}

#[test]
fn anthropic_refusal_is_retried_without_images() {
    retried_once_and_remembered(Api::Anthropic);
}

#[test]
fn responses_api_refusal_is_retried_without_images() {
    retried_once_and_remembered(Api::Codex);
}

#[test]
fn a_responses_stream_error_naming_the_image_is_retried() {
    let failed = concat!(
        "event: response.failed\n",
        "data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"code\":\"invalid_image\",\"message\":\"unreadable\"}}}\n\n",
    );
    let (url, bodies) = serve(vec![Reply("200 OK", failed.to_string()), Api::Codex.ok()]);
    let (mut runtime, seen) = runtime(Api::Codex, &url, &["AAAA"]);
    runtime.run_turn("go").expect("the retry answers");
    assert_eq!(requests(&bodies), 2);
    assert_eq!(
        seen.lock().unwrap().provider_calls,
        2,
        "the failed call once, the retry once"
    );
}

#[test]
fn a_retry_that_fails_mid_stream_is_reported_too() {
    let failed = concat!(
        "event: response.failed\n",
        "data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"code\":\"invalid_image\",\"message\":\"unreadable\"}}}\n\n",
    );
    let reply = || Reply("200 OK", failed.to_string());
    let (url, bodies) = serve(vec![reply(), reply()]);
    let (mut runtime, seen) = runtime(Api::Codex, &url, &["AAAA"]);
    runtime.run_turn("go").expect_err("the retry's error");
    assert_eq!(requests(&bodies), 2);
    assert_eq!(seen.lock().unwrap().provider_calls, 2);
}

#[test]
fn text_already_streamed_is_never_retried() {
    let partial = concat!(
        "event: response.output_text.delta\n",
        "data: {\"type\":\"response.output_text.delta\",\"delta\":\"par\"}\n\n",
        "event: response.failed\n",
        "data: {\"type\":\"response.failed\",\"response\":{\"error\":{\"code\":\"invalid_image\",\"message\":\"unreadable\"}}}\n\n",
    );
    // The same error before any text is retried.
    let silent = partial.split_once("\n\n").unwrap().1;
    assert_retried(Api::Codex, Reply("200 OK", silent.to_string()), &["AAAA"]);
    let (url, bodies) = serve(vec![Reply("200 OK", partial.to_string()), Api::Codex.ok()]);
    let (mut runtime, seen) = runtime(Api::Codex, &url, &["AAAA"]);
    runtime.run_turn("go").expect_err("the stream error");
    assert_eq!(requests(&bodies), 1);
    assert_eq!(seen.lock().unwrap().provider_calls, 1);
}

#[test]
fn a_failed_retry_keeps_the_images_and_stops() {
    let other = r#"{"error":{"message":"no such thing","type":"invalid_request_error"}}"#;
    for api in APIS {
        let (url, bodies) = serve(vec![api.refusal(), bad(other), api.ok()]);
        let (mut runtime, seen) = runtime(api, &url, &["AAAA"]);
        let error = runtime.run_turn("go").expect_err("the retry's error");
        assert!(error.to_string().contains("no such thing"), "{error}");
        assert_eq!(requests(&bodies), 2, "{api:?}: one retry only");
        assert!(refusal_warnings(&seen).is_empty(), "{api:?}");
        assert_eq!(seen.lock().unwrap().provider_calls, 0, "{api:?}");
        runtime.run_turn("later").expect("later");
        assert!(body(&bodies, 2).contains("AAAA"), "{api:?}");
    }
}

/// Errors that say "image" without refusing one.
#[test]
fn an_error_that_only_mentions_images_is_not_retried() {
    let shapes = [
        r#"{"error":{"message":"the prompt, images included, is too long","type":"invalid_request_error"}}"#,
        r#"{"error":{"message":"tools.0.custom.input_schema.properties.image: schema is invalid","type":"invalid_request_error"}}"#,
        r#"{"error":{"message":"max_tokens is above the limit for image models","type":"invalid_request_error"}}"#,
        r#"{"error":{"message":"model image-9 does not support this endpoint","type":"invalid_request_error"}}"#,
        r#"{"error":{"message":"Invalid schema for function 'make_image'","type":"invalid_request_error","param":"tools[0].function.parameters","code":"invalid_function_parameters"}}"#,
        "image gateway said no",
    ];
    for api in APIS {
        for shape in shapes {
            let (url, bodies) = serve(vec![bad(shape), api.ok()]);
            let (mut runtime, _) = runtime(api, &url, &["AAAA"]);
            runtime
                .run_turn("go")
                .expect_err("the error reaches the caller");
            assert_eq!(requests(&bodies), 1, "{api:?}: {shape}");
        }
    }
}

/// The refusal shapes count only with a client-error status.
#[test]
fn an_image_message_with_another_status_is_not_retried() {
    for api in APIS {
        assert_retried(api, api.refusal(), &["AAAA"]);
        let Reply(_, body) = api.refusal();
        let (url, bodies) = serve(vec![Reply("404 Not Found", body), api.ok()]);
        let (mut runtime, _) = runtime(api, &url, &["AAAA"]);
        runtime.run_turn("go").expect_err("404");
        assert_eq!(requests(&bodies), 1, "{api:?}");
    }
}

#[test]
fn a_request_without_images_is_never_retried() {
    for api in APIS {
        assert_retried(api, api.refusal(), &["AAAA"]);
        let (url, bodies) = serve(vec![api.refusal(), api.ok()]);
        let (mut runtime, _) = runtime(api, &url, &[]);
        runtime.run_turn("go").expect_err("nothing to leave out");
        assert_eq!(requests(&bodies), 1, "{api:?}");
    }
}

#[test]
fn a_new_image_is_still_sent() {
    let call = "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c9\",\"type\":\"function\",\"function\":{\"name\":\"shot\",\"arguments\":\"{}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n";
    let api = Api::Chat;
    let (url, bodies) = serve(vec![
        api.refusal(),
        api.ok(),
        Reply("200 OK", call.to_string()),
        api.ok(),
    ]);
    let (mut runtime, seen) = runtime(api, &url, &["AAAA"]);
    runtime.run_turn("go").expect("the retry answers");
    assert_eq!(refusal_warnings(&seen).len(), 1);
    runtime
        .run_turn("again")
        .expect("a tool call with a new image");
    let last = body(&bodies, 3);
    assert!(!last.contains("AAAA"), "{last}");
    assert!(last.contains("BBBB"), "a new image is still sent: {last}");
}

#[test]
fn a_refusal_is_remembered_for_its_model_only() {
    for api in APIS {
        let (url, bodies) = serve(vec![api.refusal(), api.ok(), api.ok()]);
        let (mut runtime, _) = runtime(api, &url, &["AAAA"]);
        runtime.run_turn("go").expect("the retry answers");
        let other = match api {
            Api::Chat => "gpt-4.1",
            Api::Anthropic => "claude-opus-4-1",
            Api::Codex => "gpt-5-mini",
        };
        let fallback = runtime.api_client_mut();
        fallback.add_model_runtime(client_for(api, &url, other), other.into());
        switch_to(fallback, other);
        runtime.run_turn("again").expect("the other model");
        assert!(body(&bodies, 2).contains("AAAA"), "{api:?}");
    }
}

/// The warning shows the provider's text, bounded and with secrets masked.
#[test]
fn the_warning_text_is_bounded() {
    let long = format!(
        r#"{{"error":{{"message":"Invalid image. {}","type":"invalid_request_error"}}}}"#,
        "z".repeat(4000)
    );
    let (url, _) = serve(vec![bad(&long), Api::Chat.ok()]);
    let (mut runtime, seen) = runtime(Api::Chat, &url, &["AAAA"]);
    runtime.run_turn("go").expect("the retry answers");
    let warnings = refusal_warnings(&seen);
    assert!(
        warnings[0].contains("Invalid image. zzz"),
        "{}",
        warnings[0]
    );
    assert!(warnings[0].len() < 700, "{}", warnings[0].len());
}
