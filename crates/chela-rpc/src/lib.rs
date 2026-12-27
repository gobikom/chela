//! MCP client for chela — stdio transport, JSON-RPC 2.0.
//!
//! Provides [`McpClient`] for connecting to a single MCP server and
//! [`McpRegistry`] for managing multiple servers with tool name prefixing.

pub mod jsonrpc;
pub mod mcp;
pub mod names;
pub mod registry;
pub mod tls;

pub use mcp::{sweep_for_exit, McpClient, McpDiagnostics, McpError, McpServerConfig, McpToolDef};
pub use names::ToolNameMap;
pub use registry::McpRegistry;
