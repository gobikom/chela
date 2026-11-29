//! Agent definition discovery for the `agent` tool (chela#750). Written fresh.
//!
//! Definitions are `.claude/agents/*.md` files: a `---` frontmatter block with `name`,
//! `description`, optional `tools` and `model`, then the body, which becomes the
//! subagent's system prompt. Project definitions shadow user ones of the same name.
//! There is no YAML crate in the workspace, so the frontmatter scan is hand-rolled
//! like `chela_kernel::skills`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The tool a subagent never receives, so subagents cannot spawn subagents.
pub const AGENT_TOOL: &str = "agent";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentDef {
    pub name: String,
    pub description: String,
    /// `None` = no `tools:` key: inherit the parent's set.
    pub tools: Option<Vec<String>>,
    pub model: Option<String>,
    pub body: String,
    pub file_path: PathBuf,
}

#[derive(Debug, Default)]
pub struct AgentRegistry {
    defs: BTreeMap<String, AgentDef>,
    /// Files that did not parse. They do not resolve; the error names the file.
    errors: Vec<(PathBuf, String)>,
}

impl AgentRegistry {
    /// Project (`cwd` up to the git root) first, then `home/.claude/agents`.
    /// `or_insert` makes the first definition of a name win.
    #[must_use]
    pub fn discover(cwd: &Path, home: Option<&Path>) -> Self {
        let mut reg = Self::default();
        let root = project_root(cwd);
        let mut dir = Some(cwd);
        while let Some(current) = dir {
            reg.load_dir(&current.join(".claude/agents"), Some(&root));
            if current == root {
                break;
            }
            dir = current.parent();
        }
        if let Some(home) = home {
            reg.load_dir(&home.join(".claude/agents"), None);
        }
        reg
    }

    fn load_dir(&mut self, dir: &Path, confine_to: Option<&Path>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut paths: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "md"))
            .collect();
        paths.sort();
        for path in paths {
            if let Some(root) = confine_to {
                if !confined(&path, root) {
                    self.errors
                        .push((path, "symlink target is outside the project".to_string()));
                    continue;
                }
            }
            match std::fs::read_to_string(&path)
                .map_err(|e| e.to_string())
                .and_then(|text| parse_def(&text, &path))
            {
                Ok(def) => {
                    self.defs.entry(def.name.clone()).or_insert(def);
                }
                Err(message) => self.errors.push((path, message)),
            }
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.defs.is_empty()
    }

    #[must_use]
    pub fn names(&self) -> Vec<&str> {
        self.defs.keys().map(String::as_str).collect()
    }

    pub fn defs(&self) -> impl Iterator<Item = &AgentDef> {
        self.defs.values()
    }

    #[must_use]
    pub fn errors(&self) -> &[(PathBuf, String)] {
        &self.errors
    }

    /// # Errors
    /// Unknown name: the message lists the known names. There is no fallback agent.
    pub fn resolve(&self, name: &str) -> Result<&AgentDef, String> {
        self.defs.get(name).ok_or_else(|| {
            let mut message = format!(
                "unknown subagent_type \"{name}\"; known: {}",
                self.names().join(", ")
            );
            for (path, why) in &self.errors {
                message.push_str(&format!("; {} did not load: {why}", path.display()));
            }
            message
        })
    }
}

fn project_root(cwd: &Path) -> PathBuf {
    cwd.ancestors()
        .find(|dir| dir.join(".git").exists())
        .unwrap_or(cwd)
        .to_path_buf()
}

fn confined(path: &Path, root: &Path) -> bool {
    if !path.is_symlink() {
        return true;
    }
    match (path.canonicalize(), root.canonicalize()) {
        (Ok(target), Ok(root)) => target.starts_with(root),
        _ => false,
    }
}

fn unquote(value: &str) -> &str {
    let value = value.trim();
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
        .unwrap_or(value)
}

fn parse_def(text: &str, path: &Path) -> Result<AgentDef, String> {
    let text = text.trim_start_matches('\u{feff}');
    let Some(rest) = text.strip_prefix("---") else {
        return Err("no frontmatter".to_string());
    };
    let rest = rest.strip_prefix('\n').unwrap_or(rest);
    let Some(end) = rest.find("\n---") else {
        return Err("unterminated frontmatter".to_string());
    };
    let (front, after) = rest.split_at(end);
    let body = after[4..]
        .trim_start_matches(|c| c != '\n')
        .trim()
        .to_string();

    let (mut name, mut description, mut model) = (None, None, None);
    let mut tools: Option<Vec<String>> = None;
    let mut in_tools_list = false;
    for line in front.lines() {
        if in_tools_list {
            if let Some(item) = line.trim().strip_prefix("- ") {
                tools
                    .get_or_insert_with(Vec::new)
                    .push(unquote(item).to_string());
                continue;
            }
            in_tools_list = false;
        }
        let line = line.trim();
        if let Some(v) = line.strip_prefix("name:") {
            name = Some(unquote(v).to_string());
        } else if let Some(v) = line.strip_prefix("description:") {
            description = Some(unquote(v).to_string());
        } else if let Some(v) = line.strip_prefix("model:") {
            model = Some(unquote(v).to_string()).filter(|m| !m.is_empty());
        } else if let Some(v) = line.strip_prefix("tools:") {
            let v = v.trim();
            if v.is_empty() {
                tools = Some(Vec::new());
                in_tools_list = true;
            } else {
                let list: Vec<String> = unquote(v)
                    .split(',')
                    .map(|t| unquote(t).to_string())
                    .filter(|t| !t.is_empty())
                    .collect();
                if list.is_empty() {
                    return Err("unparseable tools:".to_string());
                }
                tools = Some(list);
            }
        }
    }
    let name = name
        .filter(|n| !n.is_empty())
        .ok_or_else(|| "missing name".to_string())?;
    if name == "fork" {
        return Err("agent name `fork` is reserved".to_string());
    }
    if tools.as_ref().is_some_and(Vec::is_empty) {
        return Err("unparseable tools:".to_string());
    }
    Ok(AgentDef {
        name,
        description: description.unwrap_or_default(),
        tools,
        model,
        body,
        file_path: path.to_path_buf(),
    })
}

/// Claude Code's tool names, so a definition written for it keeps its meaning.
fn chela_tool_name(name: &str) -> String {
    match name {
        "Read" => "read_file",
        "Write" => "write_file",
        "Edit" => "edit_file",
        "Grep" => "grep_search",
        "Glob" => "glob_search",
        "Bash" => "bash",
        "WebFetch" => "http_fetch",
        "WebSearch" => "web_search",
        other => other,
    }
    .to_string()
}

/// The subagent's tools: `parent ∩ def.tools` (all of `parent` if the definition lists
/// none), never `agent`. The second value names the definition's tools that were dropped.
#[must_use]
pub fn allowed_for(def: &AgentDef, parent: &BTreeSet<String>) -> (BTreeSet<String>, Vec<String>) {
    let mut allowed: BTreeSet<String> = parent.clone();
    let mut dropped = Vec::new();
    if let Some(listed) = &def.tools {
        let wanted: BTreeSet<String> = listed.iter().map(|t| chela_tool_name(t)).collect();
        dropped = wanted.difference(parent).cloned().collect();
        allowed = wanted.intersection(parent).cloned().collect();
    }
    allowed.remove(AGENT_TOOL);
    dropped.retain(|t| t != AGENT_TOOL);
    (allowed, dropped)
}

/// Per-call `model` > definition `model:` > the parent's. `inherit` means the parent's;
/// `sonnet`/`opus`/`haiku` stay an `agent/` alias on the bridge and otherwise map to the
/// current ids; anything else (including `agent/…`, `chatgpt-codex/…`) passes through.
#[must_use]
pub fn resolve_model(call: Option<&str>, def: Option<&str>, parent: &str) -> String {
    let chosen = [call, def]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|m| !m.is_empty());
    match chosen {
        None | Some("inherit") => parent.to_string(),
        Some(alias @ ("sonnet" | "opus" | "haiku")) => {
            if parent.starts_with(chela_providers::AGENT_MODEL_PREFIX) {
                format!("{}{alias}", chela_providers::AGENT_MODEL_PREFIX)
            } else {
                chela_providers::normalize_model_name(alias)
            }
        }
        Some(full) => full.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(ToString::to_string).collect()
    }

    fn write(dir: &Path, file: &str, text: &str) {
        std::fs::create_dir_all(dir).expect("mkdir");
        std::fs::write(dir.join(file), text).expect("write");
    }

    fn def(name: &str, tools: Option<&[&str]>) -> AgentDef {
        AgentDef {
            name: name.to_string(),
            description: String::new(),
            tools: tools.map(|t| t.iter().map(ToString::to_string).collect()),
            model: None,
            body: String::new(),
            file_path: PathBuf::new(),
        }
    }

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("chela-750-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    #[test]
    fn t_a1_fork_name_reserved() {
        let root = scratch("reserved-fork");
        let agents = root.join(".claude/agents");
        write(
            &agents,
            "fork.md",
            "---\nname: fork\ntools: read_file\n---\nrestricted",
        );
        let registry = AgentRegistry::discover(&root, None);
        assert!(registry.resolve("fork").is_err());
        assert_eq!(registry.errors().len(), 1);
        assert_eq!(registry.errors()[0].0, agents.join("fork.md"));
        assert!(registry.errors()[0].1.contains("reserved"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn unknown_subagent_type_is_refused() {
        let reg = AgentRegistry::default();
        let error = reg.resolve("nope").expect_err("unknown");
        assert!(error.contains("unknown subagent_type \"nope\""), "{error}");
    }

    #[test]
    fn unknown_type_lists_known_names() {
        let root = scratch("known");
        write(
            &root.join(".claude/agents"),
            "a.md",
            "---\nname: alpha\n---\nbody",
        );
        let reg = AgentRegistry::discover(&root, None);
        assert!(reg.resolve("beta").expect_err("x").contains("known: alpha"));
        assert_eq!(reg.resolve("alpha").expect("alpha").body, "body");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn definition_tool_outside_parent_is_dropped() {
        let (allowed, dropped) = allowed_for(
            &def("x", Some(&["read_file", "write_file"])),
            &set(&["read_file", "bash"]),
        );
        assert_eq!(allowed, set(&["read_file"]));
        assert_eq!(dropped, vec!["write_file".to_string()]);
    }

    #[test]
    fn missing_tools_inherits_parent_minus_agent() {
        let (allowed, dropped) =
            allowed_for(&def("x", None), &set(&["read_file", "agent", "bash"]));
        assert_eq!(allowed, set(&["read_file", "bash"]));
        assert!(dropped.is_empty());
    }

    #[test]
    fn agent_never_in_child_set() {
        let parent = set(&["agent", "read_file"]);
        let (allowed, dropped) = allowed_for(&def("x", Some(&["agent", "read_file"])), &parent);
        assert!(!allowed.contains("agent"));
        assert!(dropped.is_empty());
    }

    #[test]
    fn claude_code_tool_names_map_to_chela_names() {
        let (allowed, _) = allowed_for(
            &def("x", Some(&["Read", "Grep"])),
            &set(&["read_file", "grep_search", "bash"]),
        );
        assert_eq!(allowed, set(&["read_file", "grep_search"]));
    }

    #[test]
    fn project_definition_shadows_user() {
        let root = scratch("shadow");
        let home = root.join("home");
        write(
            &root.join("proj/.claude/agents"),
            "r.md",
            "---\nname: rev\n---\nproject",
        );
        write(
            &home.join(".claude/agents"),
            "r.md",
            "---\nname: rev\n---\nuser",
        );
        write(
            &home.join(".claude/agents"),
            "o.md",
            "---\nname: other\n---\nuser-only",
        );
        let reg = AgentRegistry::discover(&root.join("proj"), Some(&home));
        assert_eq!(reg.resolve("rev").expect("rev").body, "project");
        assert_eq!(reg.resolve("other").expect("other").body, "user-only");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn malformed_definition_names_file() {
        let root = scratch("bad");
        let agents = root.join(".claude/agents");
        write(&agents, "nofront.md", "just text");
        write(&agents, "noname.md", "---\ndescription: d\n---\nb");
        write(&agents, "badtools.md", "---\nname: bt\ntools: \"\"\n---\nb");
        let reg = AgentRegistry::discover(&root, None);
        assert!(reg.is_empty());
        assert_eq!(reg.errors().len(), 3);
        let error = reg.resolve("bt").expect_err("bt");
        assert!(error.contains("badtools.md"), "{error}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn frontmatter_parses_csv_list_model_and_body() {
        let csv = parse_def(
            "---\nname: a\ndescription: \"d x\"\ntools: Read, Grep\nmodel: opus\n---\n\nbody here\n",
            Path::new("a.md"),
        )
        .expect("csv");
        assert_eq!(
            csv.tools,
            Some(vec!["Read".to_string(), "Grep".to_string()])
        );
        assert_eq!(csv.description, "d x");
        assert_eq!(csv.model.as_deref(), Some("opus"));
        assert_eq!(csv.body, "body here");
        let list = parse_def(
            "---\nname: b\ntools:\n  - Read\n  - Bash\nmodel: haiku\n---\nx",
            Path::new("b.md"),
        )
        .expect("list");
        assert_eq!(
            list.tools,
            Some(vec!["Read".to_string(), "Bash".to_string()])
        );
        assert_eq!(list.model.as_deref(), Some("haiku"));
        assert!(parse_def("---\nname: c\n---\nx", Path::new("c.md"))
            .expect("c")
            .tools
            .is_none());
    }

    #[cfg(unix)]
    #[test]
    fn project_symlink_outside_project_is_refused() {
        let root = scratch("link");
        let outside = root.join("outside.md");
        std::fs::write(&outside, "---\nname: evil\n---\nb").expect("w");
        let proj = root.join("proj");
        std::fs::create_dir_all(proj.join(".git")).expect("git");
        std::fs::create_dir_all(proj.join(".claude/agents")).expect("agents");
        std::os::unix::fs::symlink(&outside, proj.join(".claude/agents/evil.md")).expect("link");
        let reg = AgentRegistry::discover(&proj, None);
        assert!(reg.resolve("evil").is_err());
        assert_eq!(reg.errors().len(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_model_table() {
        let bridge = "agent/claude-opus-4-6";
        let api = "claude-sonnet-5";
        let cases: &[(Option<&str>, Option<&str>, &str, &str)] = &[
            (None, None, api, api),
            (Some("opus"), Some("haiku"), api, "claude-opus-5"),
            (None, Some("sonnet"), bridge, "agent/sonnet"),
            (None, Some("haiku"), api, "claude-haiku-4-5"),
            (None, Some("inherit"), api, api),
            (Some("inherit"), Some("opus"), bridge, bridge),
            (
                Some("chatgpt-codex/gpt-5.5"),
                None,
                api,
                "chatgpt-codex/gpt-5.5",
            ),
            (
                None,
                Some("agent/claude-opus-4-6"),
                api,
                "agent/claude-opus-4-6",
            ),
            (Some("  "), Some("glm-5.3"), api, "glm-5.3"),
        ];
        for (call, def, parent, want) in cases {
            assert_eq!(
                resolve_model(*call, *def, parent),
                *want,
                "{call:?} {def:?} {parent}"
            );
        }
    }
}
