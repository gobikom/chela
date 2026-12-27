//! chela#10: the executor hands an MCP tool's images to the kernel once, and a later call
//! (an error here) never inherits them.

use chela_kernel::ToolExecutor;
use chela_tools::ChelaToolExecutor;

const PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ";

const SERVER: &str = r#"
import sys, json
def respond(obj):
    sys.stdout.write(json.dumps(obj) + '\n')
    sys.stdout.flush()
for line in sys.stdin:
    req = json.loads(line.strip())
    method = req.get('method', '')
    rid = req.get('id')
    if method == 'initialize':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {'protocolVersion': '2025-03-26',
            'capabilities': {}, 'serverInfo': {'name': 'shots', 'version': '0.1'}}})
    elif method == 'tools/list':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {'tools': [{'name': 'take'}, {'name': 'fail'}]}})
    elif method == 'tools/call':
        name = req['params']['name']
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {'isError': name == 'fail', 'content': [
            {'type': 'text', 'text': 'shot:'},
            {'type': 'image', 'mimeType': 'image/png', 'data': 'PNG_DATA'}]}})
    elif method == 'shutdown':
        sys.exit(0)
"#;

#[test]
fn an_mcp_image_is_taken_once_and_never_by_a_later_call() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("shots.py");
    std::fs::write(&script, SERVER.replace("PNG_DATA", PNG)).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let config = chela_rpc::mcp::McpServerConfig {
        command: Some("python3".to_string()),
        url: None,
        auth_token: None,
        args: vec![script.to_string_lossy().into_owned()],
        env: std::collections::HashMap::new(),
        cwd: None,
        timeout_secs: None,
        verbose: false,
    };
    let client = rt
        .block_on(chela_rpc::mcp::McpClient::connect("shots", &config))
        .unwrap();
    let registry = chela_rpc::McpRegistry::from_clients(vec![client]).unwrap();
    let mut executor = ChelaToolExecutor::new().with_mcp_registry(registry, rt.handle().clone());

    let text = executor.execute("mcp__shots__take", "{}").unwrap();
    assert_eq!(text, "shot:\n[image: png, 33 bytes]");
    let images = executor.take_images();
    assert_eq!(images.len(), 1);
    assert_eq!(images[0].base64(), PNG);
    assert!(executor.take_images().is_empty(), "drained once");

    executor.execute("mcp__shots__take", "{}").unwrap();
    assert!(executor.execute("mcp__shots__fail", "{}").is_err());
    assert!(
        executor.take_images().is_empty(),
        "the failed call does not pass on the earlier call's image"
    );
}
