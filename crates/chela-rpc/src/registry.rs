//! Multi-server MCP registry.
//!
//! `from_config()` spawns servers from a config map; `from_clients()` accepts
//! pre-connected clients (used by tests).

use std::collections::HashMap;

use crate::mcp::{McpClient, McpError, McpServerConfig, McpToolDef};
use crate::names::ToolNameMap;

/// Manages multiple MCP server connections.
pub struct McpRegistry {
    clients: HashMap<String, McpClient>,
    name_map: ToolNameMap,
    tool_defs: Vec<McpToolDef>,
}

impl McpRegistry {
    /// Build a registry from already-connected clients.
    pub fn from_clients(clients: Vec<McpClient>) -> Result<Self, McpError> {
        let mut seen = std::collections::HashSet::new();
        for c in &clients {
            if !seen.insert(c.name()) {
                return Err(McpError::ToolName(format!(
                    "duplicate server name '{}'",
                    c.name()
                )));
            }
        }

        let server_tools: Vec<(String, Vec<McpToolDef>)> = clients
            .iter()
            .map(|c| (c.name().to_string(), c.tools().to_vec()))
            .collect();

        let name_map = ToolNameMap::build(&server_tools)?;

        let tool_defs: Vec<McpToolDef> = server_tools
            .iter()
            .flat_map(|(server, tools)| {
                tools.iter().map(move |t| McpToolDef {
                    name: format!("mcp__{server}__{}", t.name),
                    description: t.description.clone(),
                    input_schema: t.input_schema.clone(),
                })
            })
            .collect();

        let client_map: HashMap<String, McpClient> = clients
            .into_iter()
            .map(|c| (c.name().to_string(), c))
            .collect();

        Ok(Self {
            clients: client_map,
            name_map,
            tool_defs,
        })
    }

    /// Spawn servers from a config map, connect, discover tools.
    ///
    /// Servers that fail to start are logged and skipped — a single broken
    /// server does not block the rest.
    pub async fn from_config(servers: &HashMap<String, McpServerConfig>) -> Result<Self, McpError> {
        Self::from_config_while(servers, || true).await
    }

    /// Check admission immediately before each connection, including after a slow handshake.
    pub async fn from_config_while(
        servers: &HashMap<String, McpServerConfig>,
        mut admit: impl FnMut() -> bool,
    ) -> Result<Self, McpError> {
        let total = servers.len();
        let mut clients = Vec::new();
        let mut failed = 0usize;
        for (name, config) in servers {
            if !admit() {
                break;
            }
            match McpClient::connect(name, config).await {
                Ok(client) => clients.push(client),
                Err(e) => {
                    chela_transport::feprintln!("[mcp] server '{name}' failed to start: {e}");
                    failed += 1;
                }
            }
        }
        if failed > 0 {
            chela_transport::feprintln!(
                "[mcp] {}/{total} configured servers failed to start — {} MCP tools available",
                failed,
                clients.iter().map(|c| c.tools().len()).sum::<usize>()
            );
        }
        Self::from_clients(clients)
    }

    /// Static snapshot of all discovered tool definitions (prefixed names).
    pub fn tool_defs(&self) -> &[McpToolDef] {
        &self.tool_defs
    }

    /// Number of connected servers.
    pub fn server_count(&self) -> usize {
        self.clients.len()
    }

    /// Call a tool by its prefixed name.
    pub async fn call(&mut self, exposed_name: &str, arguments: &str) -> Result<String, McpError> {
        Ok(self.call_content(exposed_name, arguments).await?.text)
    }

    /// chela#10: [`Self::call`] that also returns the result's validated images.
    pub async fn call_content(
        &mut self,
        exposed_name: &str,
        arguments: &str,
    ) -> Result<crate::mcp::McpToolOutput, McpError> {
        let (server, original_tool) = self
            .name_map
            .resolve(exposed_name)
            .ok_or_else(|| McpError::ToolCall(format!("unknown tool: {exposed_name}")))?;

        let server = server.to_string();
        let original_tool = original_tool.to_string();

        let client = self
            .clients
            .get_mut(&server)
            .ok_or_else(|| McpError::ToolCall(format!("server '{server}' not connected")))?;

        client.call_tool_content(&original_tool, arguments).await
    }

    /// Kernel-internal call by server name + tool name, bypassing exposed-name
    /// dispatch. No policy evaluation, no tool cache, no observer events.
    /// Used by memory recall/learn (#288) and code intelligence enrichment (#292).
    pub async fn call_raw(
        &mut self,
        server: &str,
        tool: &str,
        arguments: &str,
    ) -> Result<String, McpError> {
        let client = self
            .clients
            .get_mut(server)
            .ok_or_else(|| McpError::ToolCall(format!("server '{server}' not connected")))?;
        client.call_tool(tool, arguments).await
    }

    /// Graceful shutdown of all servers.
    pub async fn shutdown_all(&mut self) {
        for client in self.clients.values_mut() {
            client.shutdown().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::McpServerConfig;
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    static REG_TEST_COUNTER: AtomicU64 = AtomicU64::new(1000);

    fn mock_server_script() -> String {
        r#"#!/usr/bin/env python3
import sys, json

def respond(obj):
    sys.stdout.write(json.dumps(obj) + '\n')
    sys.stdout.flush()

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
            {'name': 'ping', 'description': 'Ping tool', 'inputSchema': {'type': 'object'}},
        ]}})
    elif method == 'tools/call':
        args = req['params']['arguments']
        respond({'jsonrpc': '2.0', 'id': rid, 'result': {
            'content': [{'type': 'text', 'text': f"pong: {json.dumps(args)}"}],
            'isError': False
        }})
    elif method == 'shutdown':
        sys.exit(0)
"#
        .to_string()
    }

    fn write_mock(content: &str) -> std::path::PathBuf {
        let id = REG_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("chela-reg-test-{}-{}", std::process::id(), id));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("mock_server.py");
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(content.as_bytes()).unwrap();
        path
    }

    fn mock_config(script_path: &std::path::Path) -> McpServerConfig {
        McpServerConfig {
            command: Some("python3".to_string()),
            url: None,
            auth_token: None,
            args: vec![script_path.to_string_lossy().to_string()],
            env: HashMap::new(),
            cwd: None,
            timeout_secs: None,
            verbose: false,
        }
    }

    #[tokio::test]
    async fn from_clients_builds_prefixed_tool_defs() {
        let script = mock_server_script();
        let path = write_mock(&script);
        let client = McpClient::connect("test-srv", &mock_config(&path))
            .await
            .unwrap();

        let registry = McpRegistry::from_clients(vec![client]).unwrap();
        assert_eq!(registry.server_count(), 1);
        assert_eq!(registry.tool_defs().len(), 1);
        assert_eq!(registry.tool_defs()[0].name, "mcp__test-srv__ping");

        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn call_routes_to_correct_server() {
        let script = mock_server_script();
        let path = write_mock(&script);
        let client = McpClient::connect("route-srv", &mock_config(&path))
            .await
            .unwrap();

        let mut registry = McpRegistry::from_clients(vec![client]).unwrap();
        let result = registry
            .call("mcp__route-srv__ping", r#"{"v":1}"#)
            .await
            .unwrap();
        assert!(result.contains("pong"));

        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn call_unknown_tool_returns_error() {
        let script = mock_server_script();
        let path = write_mock(&script);
        let client = McpClient::connect("err-srv", &mock_config(&path))
            .await
            .unwrap();

        let mut registry = McpRegistry::from_clients(vec![client]).unwrap();
        let result = registry.call("mcp__err-srv__nonexistent", "{}").await;
        match &result {
            Err(McpError::ToolCall(msg)) => assert!(msg.contains("unknown tool")),
            other => panic!("expected ToolCall error, got {other:?}"),
        }

        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn call_unregistered_server_returns_unknown_tool() {
        let script = mock_server_script();
        let path = write_mock(&script);
        let client = McpClient::connect("disc-srv", &mock_config(&path))
            .await
            .unwrap();

        let mut registry = McpRegistry::from_clients(vec![client]).unwrap();
        let result = registry.call("mcp__other-srv__ping", "{}").await;
        match &result {
            Err(McpError::ToolCall(msg)) => assert!(msg.contains("unknown tool")),
            other => panic!("expected ToolCall error, got {other:?}"),
        }

        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn rejects_duplicate_server_names() {
        let script = mock_server_script();
        let path1 = write_mock(&script);
        let path2 = write_mock(&script);
        let client1 = McpClient::connect("dup-srv", &mock_config(&path1))
            .await
            .unwrap();
        let client2 = McpClient::connect("dup-srv", &mock_config(&path2))
            .await
            .unwrap();

        let result = McpRegistry::from_clients(vec![client1, client2]);
        match result {
            Err(McpError::ToolName(msg)) => assert!(msg.contains("duplicate server name")),
            Err(e) => panic!("expected ToolName error, got: {e}"),
            Ok(_) => panic!("expected error, got Ok"),
        }

        std::fs::remove_dir_all(path1.parent().unwrap()).ok();
        std::fs::remove_dir_all(path2.parent().unwrap()).ok();
    }

    #[tokio::test]
    async fn from_config_skips_failed_servers() {
        let script = mock_server_script();
        let path = write_mock(&script);

        let mut servers = HashMap::new();
        servers.insert("good-srv".to_string(), mock_config(&path));
        servers.insert(
            "bad-srv".to_string(),
            McpServerConfig {
                command: Some("/nonexistent/binary".to_string()),
                url: None,
                auth_token: None,
                args: vec![],
                env: HashMap::new(),
                cwd: None,
                timeout_secs: None,
                verbose: false,
            },
        );

        let registry = McpRegistry::from_config(&servers).await.unwrap();
        assert_eq!(registry.server_count(), 1);
        assert_eq!(registry.tool_defs().len(), 1);
        assert!(registry.tool_defs()[0].name.contains("good-srv"));

        std::fs::remove_dir_all(path.parent().unwrap()).ok();
    }
}
