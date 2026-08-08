//! MCP client — stdio transport for a single MCP server.

use std::collections::HashMap;
use std::process::Stdio;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;

use crate::jsonrpc;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const PROTOCOL_VERSION: &str = "2025-03-26";
const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug)]
pub enum McpError {
    Spawn(String),
    Io(std::io::Error),
    Protocol(String),
    Timeout,
    ToolCall(String),
    ToolName(String),
}

impl std::fmt::Display for McpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Spawn(msg) => write!(f, "mcp spawn: {msg}"),
            Self::Io(err) => write!(f, "mcp io: {err}"),
            Self::Protocol(msg) => write!(f, "mcp protocol: {msg}"),
            Self::Timeout => write!(f, "mcp timeout"),
            Self::ToolCall(msg) => write!(f, "mcp tool call: {msg}"),
            Self::ToolName(msg) => write!(f, "mcp tool name: {msg}"),
        }
    }
}

impl std::error::Error for McpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for McpError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Tool definition discovered from an MCP server.
#[derive(Debug, Clone)]
pub struct McpToolDef {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

/// Configuration for spawning an MCP server.
#[derive(Debug, Clone)]
pub struct McpServerConfig {
    pub command: String,
    pub args: Vec<String>,
    pub env: HashMap<String, String>,
    pub cwd: Option<String>,
    pub timeout_secs: Option<u64>,
}

/// Client for a single stdio MCP server.
pub struct McpClient {
    name: String,
    child: Child,
    stdin: tokio::io::BufWriter<tokio::process::ChildStdin>,
    stdout: BufReader<tokio::process::ChildStdout>,
    #[allow(dead_code)]
    stderr_task: JoinHandle<()>,
    tools: Vec<McpToolDef>,
    request_id: u64,
    timeout: Duration,
    broken: bool,
}

impl McpClient {
    /// Spawn an MCP server, run the initialize handshake, and discover tools.
    pub async fn connect(name: &str, config: &McpServerConfig) -> Result<Self, McpError> {
        let mut cmd = Command::new(&config.command);
        cmd.args(&config.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        if let Some(cwd) = &config.cwd {
            cmd.current_dir(cwd);
        }
        for (k, v) in &config.env {
            cmd.env(k, v);
        }

        #[cfg(unix)]
        cmd.process_group(0);

        let mut child = cmd
            .spawn()
            .map_err(|e| McpError::Spawn(format!("failed to start '{}': {e}", config.command)))?;

        let child_stdin = child
            .stdin
            .take()
            .ok_or_else(|| McpError::Spawn("stdin not captured".into()))?;
        let child_stdout = child
            .stdout
            .take()
            .ok_or_else(|| McpError::Spawn("stdout not captured".into()))?;
        let child_stderr = child
            .stderr
            .take()
            .ok_or_else(|| McpError::Spawn("stderr not captured".into()))?;

        let server_name = name.to_string();
        let stderr_task = tokio::spawn(async move {
            let reader = BufReader::new(child_stderr);
            let mut lines = reader.lines();
            loop {
                match lines.next_line().await {
                    Ok(Some(line)) => {
                        if line.len() > MAX_LINE_BYTES {
                            eprintln!(
                                "[mcp:{server_name}:stderr] line too long ({} bytes), truncated",
                                line.len()
                            );
                            continue;
                        }
                        eprintln!("[mcp:{server_name}:stderr] {line}");
                    }
                    Ok(None) => break,
                    Err(e) => {
                        eprintln!("[mcp:{server_name}:stderr] read error: {e}");
                        break;
                    }
                }
            }
        });

        let timeout = config
            .timeout_secs
            .map(Duration::from_secs)
            .unwrap_or(DEFAULT_TIMEOUT);

        let mut client = Self {
            name: name.to_string(),
            child,
            stdin: tokio::io::BufWriter::new(child_stdin),
            stdout: BufReader::new(child_stdout),
            stderr_task,
            tools: Vec::new(),
            request_id: 0,
            timeout,
            broken: false,
        };

        client.handshake().await?;
        client.tools = client.discover_tools().await?;

        Ok(client)
    }

    /// Full MCP initialize handshake.
    async fn handshake(&mut self) -> Result<(), McpError> {
        let init_params = json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {
                "roots": { "listChanged": false }
            },
            "clientInfo": {
                "name": "chela",
                "version": env!("CARGO_PKG_VERSION")
            }
        });

        let resp = self.send_request("initialize", Some(init_params)).await?;

        if let Some(err) = resp.error {
            return Err(McpError::Protocol(format!("initialize failed: {err}")));
        }

        self.send_notification("notifications/initialized", None)
            .await?;

        Ok(())
    }

    /// Discover tools via `tools/list`.
    async fn discover_tools(&mut self) -> Result<Vec<McpToolDef>, McpError> {
        let resp = self.send_request("tools/list", None).await?;

        if let Some(err) = resp.error {
            return Err(McpError::Protocol(format!("tools/list failed: {err}")));
        }

        let result = resp
            .result
            .ok_or_else(|| McpError::Protocol("tools/list returned no result".into()))?;

        #[derive(Deserialize)]
        struct ToolsResult {
            tools: Vec<RawTool>,
        }
        #[derive(Deserialize)]
        struct RawTool {
            name: String,
            #[serde(default)]
            description: Option<String>,
            #[serde(default, rename = "inputSchema")]
            input_schema: Option<Value>,
        }

        let parsed: ToolsResult = serde_json::from_value(result)
            .map_err(|e| McpError::Protocol(format!("tools/list parse error: {e}")))?;

        Ok(parsed
            .tools
            .into_iter()
            .map(|t| McpToolDef {
                name: t.name,
                description: t.description.unwrap_or_default(),
                input_schema: t.input_schema.unwrap_or_else(|| json!({"type": "object"})),
            })
            .collect())
    }

    /// Call a tool on this server.
    pub async fn call_tool(
        &mut self,
        tool_name: &str,
        arguments: &str,
    ) -> Result<String, McpError> {
        if self.broken {
            return Err(McpError::Protocol(format!(
                "server '{}' connection is broken after a previous write failure",
                self.name
            )));
        }
        let args: Value = serde_json::from_str(arguments)
            .map_err(|e| McpError::ToolCall(format!("invalid JSON arguments: {e}")))?;

        let params = json!({
            "name": tool_name,
            "arguments": args
        });

        let resp = self.send_request("tools/call", Some(params)).await?;

        if let Some(err) = resp.error {
            return Err(McpError::ToolCall(format!("{err}")));
        }

        let result = resp
            .result
            .ok_or_else(|| McpError::ToolCall("no result returned".into()))?;

        #[derive(Deserialize)]
        struct ToolResult {
            content: Vec<ContentBlock>,
            #[serde(default, rename = "isError")]
            is_error: bool,
        }
        #[derive(Deserialize)]
        #[serde(tag = "type")]
        enum ContentBlock {
            #[serde(rename = "text")]
            Text { text: String },
            #[serde(other)]
            Other,
        }

        let parsed: ToolResult = serde_json::from_value(result)
            .map_err(|e| McpError::ToolCall(format!("result parse error: {e}")))?;

        let text: String = parsed
            .content
            .into_iter()
            .filter_map(|block| match block {
                ContentBlock::Text { text } => Some(text),
                ContentBlock::Other => None,
            })
            .collect::<Vec<_>>()
            .join("\n");

        if parsed.is_error {
            return Err(McpError::ToolCall(text));
        }

        Ok(text)
    }

    /// Discovered tool definitions.
    pub fn tools(&self) -> &[McpToolDef] {
        &self.tools
    }

    /// Server name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Send a JSON-RPC request and wait for the matching response.
    async fn send_request(
        &mut self,
        method: &str,
        params: Option<Value>,
    ) -> Result<jsonrpc::Response, McpError> {
        self.request_id += 1;
        let id = self.request_id;
        let req = jsonrpc::Request::new(id, method, params);

        let mut line = serde_json::to_string(&req)
            .map_err(|e| McpError::Protocol(format!("serialize error: {e}")))?;
        line.push('\n');

        match tokio::time::timeout(self.timeout, async {
            self.stdin.write_all(line.as_bytes()).await?;
            self.stdin.flush().await?;
            self.read_response(id).await
        })
        .await
        {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(e)) => {
                self.broken = true;
                Err(e)
            }
            Err(_) => {
                self.broken = true;
                Err(McpError::Timeout)
            }
        }
    }

    /// Send a JSON-RPC notification (no response expected).
    async fn send_notification(
        &mut self,
        method: &str,
        params: Option<Value>,
    ) -> Result<(), McpError> {
        let notif = jsonrpc::Notification::new(method, params);
        let mut line = serde_json::to_string(&notif)
            .map_err(|e| McpError::Protocol(format!("serialize error: {e}")))?;
        line.push('\n');

        match tokio::time::timeout(self.timeout, async {
            self.stdin.write_all(line.as_bytes()).await?;
            self.stdin.flush().await?;
            Ok::<(), McpError>(())
        })
        .await
        {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                self.broken = true;
                Err(e)
            }
            Err(_) => {
                self.broken = true;
                Err(McpError::Timeout)
            }
        }
    }

    /// Read lines from stdout until we find a response matching `expected_id`.
    /// Server notifications are logged and skipped.
    ///
    /// Note: `read_line` allocates fully before the MAX_LINE_BYTES check.
    /// The outer `tokio::time::timeout` in `send_request` bounds the damage
    /// window. A truly bounded reader (fill_buf/consume loop) is deferred.
    async fn read_response(&mut self, expected_id: u64) -> Result<jsonrpc::Response, McpError> {
        let mut buf = String::new();
        loop {
            buf.clear();
            let n = self.stdout.read_line(&mut buf).await?;
            if n == 0 {
                return Err(McpError::Protocol(
                    "server closed stdout before responding".into(),
                ));
            }
            if buf.len() > MAX_LINE_BYTES {
                return Err(McpError::Protocol(format!(
                    "server sent line exceeding {} bytes",
                    MAX_LINE_BYTES
                )));
            }

            let trimmed = buf.trim();
            if trimmed.is_empty() {
                continue;
            }

            let resp: jsonrpc::Response = match serde_json::from_str(trimmed) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("[mcp:{}:parse-error] {e}: {trimmed}", self.name);
                    continue;
                }
            };

            if resp.is_notification() {
                eprintln!("[mcp:{}:notification] {trimmed}", self.name);
                continue;
            }

            if resp.id == Some(expected_id) {
                return Ok(resp);
            }

            eprintln!(
                "[mcp:{}:stale-response] expected id {expected_id}, got {:?}",
                self.name, resp.id
            );
        }
    }

    /// Send shutdown notification. Called before drop.
    pub async fn shutdown(&mut self) {
        if let Err(e) = self.send_notification("shutdown", None).await {
            eprintln!("[mcp:{}:shutdown] failed to notify: {e}", self.name);
        }
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            if let Some(pid) = self.child.id() {
                let pid = pid as i32;
                if pid > 0 {
                    unsafe {
                        libc::killpg(pid, libc::SIGTERM);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn mock_server_script(behavior: &str) -> String {
        format!(
            r#"#!/usr/bin/env python3
import sys, json

def respond(obj):
    sys.stdout.write(json.dumps(obj) + '\n')
    sys.stdout.flush()

{behavior}
"#
        )
    }

    use std::sync::atomic::{AtomicU64, Ordering};
    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn write_script(content: &str) -> std::path::PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("chela-mcp-test-{}-{}", std::process::id(), id));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("mock_server.py");
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(content.as_bytes()).unwrap();
        path
    }

    fn mock_config(script_path: &std::path::Path, timeout_secs: Option<u64>) -> McpServerConfig {
        McpServerConfig {
            command: "python3".to_string(),
            args: vec![script_path.to_string_lossy().to_string()],
            env: HashMap::new(),
            cwd: None,
            timeout_secs,
        }
    }

    #[tokio::test]
    async fn connect_and_discover_tools() {
        let script = mock_server_script(
            r#"
for line in sys.stdin:
    req = json.loads(line.strip())
    method = req.get('method', '')
    rid = req.get('id')
    if method == 'initialize':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'protocolVersion': '2025-03-26',
            'capabilities': {},
            'serverInfo': {'name': 'mock', 'version': '0.1'}
        }})
    elif method == 'notifications/initialized':
        pass
    elif method == 'tools/list':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'tools': [
                {'name': 'search', 'description': 'Search things', 'inputSchema': {'type': 'object', 'properties': {'q': {'type': 'string'}}}},
                {'name': 'read', 'description': 'Read data'}
            ]
        }})
    elif method == 'shutdown':
        sys.exit(0)
    else:
        respond({'jsonrpc': '2.0', 'id': rid, 'error': {'code': -32601, 'message': 'not found'}})
"#,
        );
        let path = write_script(&script);
        let client = McpClient::connect("test-server", &mock_config(&path, None))
            .await
            .unwrap();

        assert_eq!(client.tools().len(), 2);
        assert_eq!(client.tools()[0].name, "search");
        assert_eq!(client.tools()[1].name, "read");
        assert_eq!(client.name(), "test-server");

        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn call_tool_returns_text() {
        let script = mock_server_script(
            r#"
for line in sys.stdin:
    req = json.loads(line.strip())
    method = req.get('method', '')
    rid = req.get('id')
    if method == 'initialize':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'protocolVersion': '2025-03-26', 'capabilities': {},
            'serverInfo': {'name': 'mock', 'version': '0.1'}
        }})
    elif method == 'notifications/initialized':
        pass
    elif method == 'tools/list':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {'tools': [
            {'name': 'echo', 'description': 'Echo back'}
        ]}})
    elif method == 'tools/call':
        args = req['params']['arguments']
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'content': [{'type': 'text', 'text': f"echoed: {args.get('msg', '')}"}],
            'isError': False
        }})
    elif method == 'shutdown':
        sys.exit(0)
"#,
        );
        let path = write_script(&script);
        let mut client = McpClient::connect("echo-srv", &mock_config(&path, None))
            .await
            .unwrap();

        let result = client
            .call_tool("echo", r#"{"msg": "hello"}"#)
            .await
            .unwrap();
        assert_eq!(result, "echoed: hello");

        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn server_crash_returns_error() {
        let script = mock_server_script(
            r#"
for line in sys.stdin:
    req = json.loads(line.strip())
    method = req.get('method', '')
    rid = req.get('id')
    if method == 'initialize':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'protocolVersion': '2025-03-26', 'capabilities': {},
            'serverInfo': {'name': 'mock', 'version': '0.1'}
        }})
    elif method == 'notifications/initialized':
        pass
    elif method == 'tools/list':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {'tools': [
            {'name': 'crash', 'description': 'Crashes'}
        ]}})
    elif method == 'tools/call':
        sys.exit(1)
"#,
        );
        let path = write_script(&script);
        let mut client = McpClient::connect("crash-srv", &mock_config(&path, None))
            .await
            .unwrap();

        let result = client.call_tool("crash", "{}").await;
        assert!(matches!(result, Err(McpError::Protocol(_))));

        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn is_error_true_returns_tool_error() {
        let script = mock_server_script(
            r#"
for line in sys.stdin:
    req = json.loads(line.strip())
    method = req.get('method', '')
    rid = req.get('id')
    if method == 'initialize':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'protocolVersion': '2025-03-26', 'capabilities': {},
            'serverInfo': {'name': 'mock', 'version': '0.1'}
        }})
    elif method == 'notifications/initialized':
        pass
    elif method == 'tools/list':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {'tools': [
            {'name': 'fail_tool', 'description': 'Always fails'}
        ]}})
    elif method == 'tools/call':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'content': [{'type': 'text', 'text': 'permission denied: cannot access /etc/shadow'}],
            'isError': True
        }})
"#,
        );
        let path = write_script(&script);
        let mut client = McpClient::connect("error-srv", &mock_config(&path, None))
            .await
            .unwrap();

        let result = client.call_tool("fail_tool", "{}").await;
        match &result {
            Err(McpError::ToolCall(msg)) => {
                assert!(msg.contains("permission denied"));
            }
            other => panic!("expected ToolCall error, got {other:?}"),
        }

        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn timeout_on_hung_server() {
        let script = mock_server_script(
            r#"
import time
for line in sys.stdin:
    req = json.loads(line.strip())
    method = req.get('method', '')
    rid = req.get('id')
    if method == 'initialize':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'protocolVersion': '2025-03-26', 'capabilities': {},
            'serverInfo': {'name': 'mock', 'version': '0.1'}
        }})
    elif method == 'notifications/initialized':
        pass
    elif method == 'tools/list':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {'tools': [
            {'name': 'hang', 'description': 'Hangs forever'}
        ]}})
    elif method == 'tools/call':
        time.sleep(60)
"#,
        );
        let path = write_script(&script);
        let mut client = McpClient::connect("hang-srv", &mock_config(&path, Some(2)))
            .await
            .unwrap();

        let result = client.call_tool("hang", "{}").await;
        assert!(matches!(result, Err(McpError::Timeout)));

        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn stderr_flood_no_deadlock() {
        let script = mock_server_script(
            r#"
import threading
def flood_stderr():
    for i in range(10000):
        sys.stderr.write(f"noise line {i}\n")
        sys.stderr.flush()
t = threading.Thread(target=flood_stderr)
t.start()
for line in sys.stdin:
    req = json.loads(line.strip())
    method = req.get('method', '')
    rid = req.get('id')
    if method == 'initialize':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'protocolVersion': '2025-03-26', 'capabilities': {},
            'serverInfo': {'name': 'mock', 'version': '0.1'}
        }})
    elif method == 'notifications/initialized':
        pass
    elif method == 'tools/list':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {'tools': [
            {'name': 'ok', 'description': 'Works fine'}
        ]}})
    elif method == 'tools/call':
        t.join()
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'content': [{'type': 'text', 'text': 'survived stderr flood'}],
            'isError': False
        }})
    elif method == 'shutdown':
        sys.exit(0)
"#,
        );
        let path = write_script(&script);
        let mut client = McpClient::connect("flood-srv", &mock_config(&path, Some(30)))
            .await
            .unwrap();

        let result = client.call_tool("ok", "{}").await.unwrap();
        assert_eq!(result, "survived stderr flood");

        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn interleaved_notifications_filtered() {
        let script = mock_server_script(
            r#"
for line in sys.stdin:
    req = json.loads(line.strip())
    method = req.get('method', '')
    rid = req.get('id')
    if method == 'initialize':
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'protocolVersion': '2025-03-26', 'capabilities': {},
            'serverInfo': {'name': 'mock', 'version': '0.1'}
        }})
    elif method == 'notifications/initialized':
        pass
    elif method == 'tools/list':
        # Send notifications BEFORE the actual response
        respond({'jsonrpc': '2.0', 'method': 'notifications/message', 'params': {'level': 'info', 'data': 'loading'}})
        respond({'jsonrpc': '2.0', 'method': 'notifications/message', 'params': {'level': 'info', 'data': 'ready'}})
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {'tools': [
            {'name': 'test', 'description': 'Test tool'}
        ]}})
"#,
        );
        let path = write_script(&script);
        let client = McpClient::connect("notif-srv", &mock_config(&path, None))
            .await
            .unwrap();

        assert_eq!(client.tools().len(), 1);
        assert_eq!(client.tools()[0].name, "test");

        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn spawn_failure_returns_error() {
        let config = McpServerConfig {
            command: "/nonexistent/binary".to_string(),
            args: vec![],
            env: HashMap::new(),
            cwd: None,
            timeout_secs: None,
        };
        let result = McpClient::connect("bad", &config).await;
        assert!(matches!(result, Err(McpError::Spawn(_))));
    }
}
