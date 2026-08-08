//! Tool name prefixing, validation, and reverse mapping.

use std::collections::HashMap;

use crate::mcp::{McpError, McpToolDef};

/// Maps prefixed tool names (`mcp__{server}__{tool}`) to their origin.
#[derive(Debug)]
pub struct ToolNameMap {
    forward: HashMap<String, (String, String)>,
}

impl ToolNameMap {
    /// Build a name map from discovered server tools.
    ///
    /// Validates each component and rejects collisions, `__` in names,
    /// non-alphanumeric characters, and prefixed names exceeding 64 chars.
    pub fn build(servers: &[(String, Vec<McpToolDef>)]) -> Result<Self, McpError> {
        let mut forward = HashMap::new();

        for (server_name, tools) in servers {
            validate_component(server_name, "server")?;

            for tool in tools {
                validate_component(&tool.name, "tool")?;

                let exposed = format!("mcp__{server_name}__{}", tool.name);

                if exposed.len() > 64 {
                    return Err(McpError::ToolName(format!(
                        "prefixed name '{exposed}' exceeds 64-char limit"
                    )));
                }

                if let Some((existing_server, _)) = forward.get(&exposed) {
                    return Err(McpError::ToolName(format!(
                        "collision: '{exposed}' from server '{server_name}' \
                         conflicts with server '{existing_server}'"
                    )));
                }

                forward.insert(exposed, (server_name.clone(), tool.name.clone()));
            }
        }
        Ok(Self { forward })
    }

    /// Reverse lookup: prefixed name to `(server, original_tool)`.
    pub fn resolve(&self, exposed_name: &str) -> Option<(&str, &str)> {
        self.forward
            .get(exposed_name)
            .map(|(s, t)| (s.as_str(), t.as_str()))
    }

    /// All prefixed tool names.
    pub fn exposed_names(&self) -> impl Iterator<Item = &str> {
        self.forward.keys().map(|s| s.as_str())
    }
}

fn validate_component(name: &str, kind: &str) -> Result<(), McpError> {
    if name.is_empty() {
        return Err(McpError::ToolName(format!("{kind} name is empty")));
    }
    if name.contains("__") {
        return Err(McpError::ToolName(format!(
            "{kind} name '{name}' contains '__' — breaks prefix parsing"
        )));
    }
    if !name
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return Err(McpError::ToolName(format!(
            "{kind} name '{name}' contains invalid characters \
             (allowed: alphanumeric, dash, underscore)"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tool(name: &str) -> McpToolDef {
        McpToolDef {
            name: name.to_string(),
            description: "test".to_string(),
            input_schema: json!({"type": "object"}),
        }
    }

    #[test]
    fn build_and_resolve() {
        let servers = vec![
            (
                "oracle-v3".to_string(),
                vec![tool("arra_search"), tool("arra_learn")],
            ),
            ("serena".to_string(), vec![tool("find_symbol")]),
        ];
        let map = ToolNameMap::build(&servers).unwrap();

        let (server, orig) = map.resolve("mcp__oracle-v3__arra_search").unwrap();
        assert_eq!(server, "oracle-v3");
        assert_eq!(orig, "arra_search");

        let (server, orig) = map.resolve("mcp__serena__find_symbol").unwrap();
        assert_eq!(server, "serena");
        assert_eq!(orig, "find_symbol");

        assert!(map.resolve("mcp__nonexistent__foo").is_none());
    }

    #[test]
    fn rejects_empty_server_name() {
        let servers = vec![("".to_string(), vec![tool("foo")])];
        let err = ToolNameMap::build(&servers).unwrap_err();
        assert!(matches!(err, McpError::ToolName(_)));
    }

    #[test]
    fn rejects_double_underscore_in_server() {
        let servers = vec![("my__server".to_string(), vec![tool("foo")])];
        let err = ToolNameMap::build(&servers).unwrap_err();
        match &err {
            McpError::ToolName(msg) => assert!(msg.contains("__")),
            _ => panic!("expected ToolName error"),
        }
    }

    #[test]
    fn rejects_double_underscore_in_tool() {
        let servers = vec![("srv".to_string(), vec![tool("my__tool")])];
        let err = ToolNameMap::build(&servers).unwrap_err();
        match &err {
            McpError::ToolName(msg) => assert!(msg.contains("__")),
            _ => panic!("expected ToolName error"),
        }
    }

    #[test]
    fn rejects_invalid_chars() {
        let servers = vec![("srv".to_string(), vec![tool("has spaces")])];
        assert!(ToolNameMap::build(&servers).is_err());

        let servers = vec![("srv".to_string(), vec![tool("has.dots")])];
        assert!(ToolNameMap::build(&servers).is_err());

        let servers = vec![("srv/bad".to_string(), vec![tool("ok")])];
        assert!(ToolNameMap::build(&servers).is_err());
    }

    #[test]
    fn rejects_too_long() {
        let long_server = "a".repeat(30);
        let long_tool = "b".repeat(30);
        // mcp__ (5) + 30 + __ (2) + 30 = 67 > 64
        let servers = vec![(long_server, vec![tool(&long_tool)])];
        let err = ToolNameMap::build(&servers).unwrap_err();
        match &err {
            McpError::ToolName(msg) => assert!(msg.contains("64-char")),
            _ => panic!("expected ToolName error"),
        }
    }

    #[test]
    fn rejects_collision() {
        let servers = vec![
            ("srv1".to_string(), vec![tool("foo")]),
            ("srv1".to_string(), vec![tool("foo")]),
        ];
        let err = ToolNameMap::build(&servers).unwrap_err();
        match &err {
            McpError::ToolName(msg) => assert!(msg.contains("collision")),
            _ => panic!("expected ToolName error"),
        }
    }

    #[test]
    fn accepts_valid_names() {
        let servers = vec![
            ("oracle-v3".to_string(), vec![tool("arra_search")]),
            ("ck".to_string(), vec![tool("ck_query")]),
            ("my_server".to_string(), vec![tool("a-tool")]),
        ];
        assert!(ToolNameMap::build(&servers).is_ok());
    }
}
