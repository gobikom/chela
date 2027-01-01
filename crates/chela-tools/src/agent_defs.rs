//! Agent definition discovery for the `agent` tool (chela#750). Written fresh.
//!
//! Definitions are `.claude/agents/*.md` files: a `---` frontmatter block with `name`,
//! `description`, optional `tools` and `model`, then the body, which becomes the
//! subagent's system prompt. Project definitions shadow user ones of the same name, and
//! both shadow the built-in `general-purpose` and `Explore`.
//! There is no YAML crate in the workspace, so the frontmatter scan is hand-rolled
//! like `chela_kernel::skills`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The tool a subagent never receives, so subagents cannot spawn subagents.
pub const AGENT_TOOL: &str = "agent";

type Builtin = (
    &'static str,
    &'static str,
    Option<&'static [&'static str]>,
    &'static str,
);

/// Built-in types (chela#760). `tools: None` inherits the parent's set; either way
/// `allowed_for` intersects with the parent's and strips `agent`, so a built-in can never
/// widen a child's tools.
const BUILTINS: &[Builtin] = &[
    (
        "general-purpose",
        "General-purpose agent for multi-step tasks and searches; inherits the parent's tools.",
        None,
        "Complete the task in the prompt. Return a concise final report of what you found or did.",
    ),
    (
        "Explore",
        "Search agent, intended read-only (bash follows the parent's policy; not enforced by the type).",
        Some(&["read_file", "grep_search", "glob_search", "bash"]),
        "Search and read only; never modify files. Return a concise report with file paths and line numbers.",
    ),
];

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

impl AgentDef {
    /// A file definition that takes the place of a built-in of the same name.
    #[must_use]
    pub fn overrides_builtin(&self) -> bool {
        self.file_path != Path::new(BUILTIN_PATH) && BUILTINS.iter().any(|b| b.0 == self.name)
    }
}

const BUILTIN_PATH: &str = "<built-in>";

#[derive(Debug, Default, Clone)]
pub struct AgentRegistry {
    defs: BTreeMap<String, AgentDef>,
    /// Files that did not parse. They do not resolve; the error names the file.
    errors: Vec<(PathBuf, String)>,
    /// chela#466: the user folder `discover` read, kept to name a definition's source.
    user_dir: Option<PathBuf>,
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
            let dir = home.join(".claude/agents");
            reg.load_dir(&dir, None);
            reg.user_dir = Some(dir);
        }
        reg.add_builtins();
        reg
    }

    /// chela#760: built-ins come last, so a project or user file of the same name wins.
    fn add_builtins(&mut self) {
        for (name, description, tools, body) in BUILTINS {
            // A file named after a built-in that failed to load must not be replaced
            // silently by it: the name stays unresolved and the error names the file.
            if self
                .errors
                .iter()
                .any(|(path, _)| path.file_stem().is_some_and(|stem| stem == *name))
            {
                continue;
            }
            self.defs
                .entry((*name).to_string())
                .or_insert_with(|| AgentDef {
                    name: (*name).to_string(),
                    description: (*description).to_string(),
                    tools: tools.map(|t| t.iter().map(ToString::to_string).collect()),
                    model: None,
                    body: (*body).to_string(),
                    file_path: PathBuf::from(BUILTIN_PATH),
                });
        }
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

    /// chela#466: where `def` came from, as a fixed word: `built-in`, `user` (a file in the
    /// user folder `discover` read) or `project` (any other file).
    #[must_use]
    pub fn source_of(&self, def: &AgentDef) -> &'static str {
        if def.file_path == Path::new(BUILTIN_PATH) {
            "built-in"
        } else if (self.user_dir.as_deref()).is_some_and(|dir| def.file_path.parent() == Some(dir))
        {
            "user"
        } else {
            "project"
        }
    }

    /// An exact name always wins. Failing that, a name that matches exactly one definition
    /// ignoring case resolves to it (chela#1126: `explore` for `Explore`), unless a
    /// definition file of that name (any case) failed to load: that is an error naming the
    /// file, never a silent fold onto the built-in.
    ///
    /// # Errors
    /// Unknown name, a case-insensitive match that is not unique, or a broken file of that
    /// name: the message lists the known names and the load errors (all sanitised) and,
    /// when one is close, a "did you mean" hint. There is no fallback agent.
    pub fn resolve(&self, name: &str) -> Result<&AgentDef, String> {
        if let Some(def) = self.defs.get(name) {
            return Ok(def);
        }
        let folded = name.to_lowercase();
        let broken_file = self.errors.iter().any(|(path, _)| {
            path.file_stem()
                .is_some_and(|stem| stem.to_string_lossy().to_lowercase() == folded)
        });
        let mut same = self.defs.iter().filter(|(k, _)| k.to_lowercase() == folded);
        let first = if broken_file { None } else { same.next() };
        if let (Some((_, def)), None) = (first, same.next()) {
            return Ok(def);
        }
        let ambiguous = first.is_some();
        let known: Vec<String> = self.names().into_iter().map(printable).collect();
        let mut message = if ambiguous {
            format!(
                "subagent_type \"{}\" matches more than one definition when case is ignored; known: {}",
                printable(name),
                known.join(", ")
            )
        } else {
            format!(
                "unknown subagent_type \"{}\"; known: {}",
                printable(name),
                known.join(", ")
            )
        };
        if let Some(close) = self.did_you_mean(&folded, ambiguous) {
            message.push_str(&format!("; did you mean \"{}\"?", printable(&close)));
        }
        for (path, why) in &self.errors {
            message.push_str(&format!(
                "; {} did not load: {}",
                printable(&path.file_name().unwrap_or_default().to_string_lossy()),
                printable(why)
            ));
        }
        Err(message)
    }

    /// The known name closest to `folded` (edit distance 2 or less), as a hint. `None` when
    /// the match is `ambiguous` (the name already matches several definitions; naming one
    /// would be arbitrary) or when nothing is close.
    fn did_you_mean(&self, folded: &str, ambiguous: bool) -> Option<String> {
        if ambiguous {
            return None;
        }
        self.defs
            .keys()
            .map(|k| (edit_distance(folded, &k.to_lowercase()), k))
            .filter(|(distance, _)| *distance <= 2)
            .min_by_key(|(distance, _)| *distance)
            .map(|(_, k)| k.clone())
    }
}

/// A string for an error message: control, bidi and invisible format characters (zero-width
/// space and joiners, word joiner and invisible operators, BOM) removed, so a definition
/// file's name, a load error or the model's text cannot rewrite the terminal or hide a
/// character (chela#1126). Capped at 80 characters.
fn printable(text: &str) -> String {
    text.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{202a}'..='\u{202e}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{200b}'..='\u{200f}'
                        | '\u{2060}'..='\u{2064}'
                        | '\u{feff}'
                )
        })
        .take(80)
        .collect()
}

/// Levenshtein distance over chars; names are short, so the quadratic table is fine.
fn edit_distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut prev = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cur = row[j + 1];
            row[j + 1] = (prev + usize::from(ca != *cb)).min(row[j] + 1).min(cur + 1);
            prev = cur;
        }
    }
    row[b.len()]
}

fn project_root(cwd: &Path) -> PathBuf {
    // An unreadable marker (Err) falls back to `cwd`: narrower than walking past it (chela#68).
    chela_policy::repo_root::find_repo_root(cwd)
        .ok()
        .flatten()
        .unwrap_or_else(|| cwd.to_path_buf())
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
pub fn chela_tool_name(name: &str) -> String {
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

/// Per-call `model` > definition `model:` > the parent's. `inherit` and an empty value
/// mean the parent's. `sonnet`/`opus`/`haiku` stay an `agent/` alias on the bridge; on an
/// Anthropic parent they map to the current ids; on every other parent provider (codex,
/// grok, zai, openai) they inherit the parent, so a Claude alias never moves the child
/// onto a different provider. Anything else, including a full id (`claude-sonnet-5`,
/// `chatgpt-codex/…`, `agent/…`), passes through; [`route_model`] then refuses one on
/// another provider.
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
            } else if chela_providers::provider_name_for_model(parent) == "anthropic" {
                chela_providers::normalize_model_name(alias)
            } else {
                parent.to_string()
            }
        }
        Some(full) => full.to_string(),
    }
}

/// The provider and credential set a model runs on: the `agent/` bridge (the Claude CLI's own
/// sign-in) apart from the provider families, after the `chela/` prefix the child strips.
/// The flag is whether a prefix names it (else `detect` only fell back to anthropic).
fn credential_route(model: &str) -> (&'static str, bool) {
    let model = (model.strip_prefix(chela_providers::CHELA_MODEL_PREFIX)).unwrap_or(model);
    if model.starts_with(chela_providers::AGENT_MODEL_PREFIX) {
        return ("agent", true);
    }
    let label = chela_providers::provider_name_for_model(model);
    (label, label != "anthropic" || model.starts_with("claude-"))
}

/// An env value as the child's startup reads it: trimmed, empty meaning unset.
fn startup_env(key: &str) -> Option<String> {
    let value = std::env::var(key).ok()?;
    Some(value.trim().to_owned()).filter(|v| !v.is_empty())
}

/// The model registry a child chela reads at startup, found the way it finds it (chela
/// `resolve_models`, with the same `locate`/`load`): `CHELA_MODEL_REGISTRY` (inherited), else
/// `soul-orchestra/models.lastgood.yaml` under `$XDG_CONFIG_HOME` or `$HOME/.config` (both
/// pinned to this process's value in the child). `None` when there is none, or it is invalid
/// (the child then runs the name as given) or named but missing (the child does not start).
#[must_use]
pub fn child_model_registry() -> Option<chela_providers::model_registry::Registry> {
    use chela_providers::model_registry::{load, locate, Lookup};
    let home = (startup_env("XDG_CONFIG_HOME").map(PathBuf::from))
        .or_else(|| startup_env("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("/tmp/.config"));
    match locate(None, startup_env("CHELA_MODEL_REGISTRY"), home) {
        Lookup::Found(path) => load(&path).ok(),
        Lookup::Missing | Lookup::ExplicitMissing(_) => None,
    }
}

/// chela#157 (110.3): a subagent's resolved `model` must use the parent's provider and
/// credential set, so neither the call, a definition nor a registry alias can move the child
/// onto another account. The registry is the child's ([`child_model_registry`]): the alias is
/// resolved here and the result is what the child gets, and the child's own second lookup of
/// that result is checked too. A model other than the parent's must name its provider (fail
/// closed: an unprefixed name would run wherever `detect` defaults). The refusal names the
/// model and the providers, never a credential.
///
/// # Errors
/// A name the child would run is on another route, or names no provider.
pub fn route_model(
    model: &str,
    parent: &str,
    registry: Option<&chela_providers::model_registry::Registry>,
) -> Result<String, String> {
    let resolve = |name: &str| registry.map_or_else(|| name.to_owned(), |r| r.resolve(name));
    let passed = resolve(model);
    let own = credential_route(parent).0;
    for name in [passed.clone(), resolve(&passed)] {
        if name == parent {
            continue;
        }
        let shown = if name == model {
            format!("\"{}\"", printable(model))
        } else {
            format!(
                "\"{}\" (registry: \"{}\")",
                printable(model),
                printable(&name)
            )
        };
        let (route, named) = credential_route(&name);
        if !named || route != own {
            let found = if named {
                format!("runs on provider {route}")
            } else {
                "names no provider".to_owned()
            };
            return Err(format!(
                "subagent model {shown} {found}, not the parent's provider {own}; an agent model \
                 must use the parent's provider and credential set"
            ));
        }
    }
    Ok(passed)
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

    /// chela#68: a bare `.git` entry no longer pins the project-root walk; a gitfile does.
    fn mark_repo(dir: &Path) {
        std::fs::create_dir_all(dir).expect("mkdir");
        std::fs::write(dir.join(".git"), "gitdir: x\n").expect("write .git");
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

    fn scratch(tag: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("chela-750-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        Scratch(dir)
    }

    /// chela#313: removes the fixture on drop, so a panicking test leaves nothing behind.
    struct Scratch(PathBuf);

    impl std::ops::Deref for Scratch {
        type Target = PathBuf;
        fn deref(&self) -> &PathBuf {
            &self.0
        }
    }

    impl AsRef<std::path::Path> for Scratch {
        fn as_ref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    // chela#760: built-in definitions.
    #[test]
    fn builtin_general_purpose_resolves_with_no_agents_dir() {
        let root = scratch("builtin");
        let reg = AgentRegistry::discover(&root, Some(&root.join("home")));
        let def = reg.resolve("general-purpose").expect("built-in");
        assert!(def.tools.is_none(), "inherits the parent's set");
        assert!(!def.body.is_empty());
        assert!(reg.resolve("Explore").is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn file_definition_overrides_builtin_project_then_user() {
        let root = scratch("override");
        let home = root.join("home");
        write(
            &home.join(".claude/agents"),
            "g.md",
            "---\nname: general-purpose\n---\nuser",
        );
        let proj = root.join("proj");
        let reg = AgentRegistry::discover(&proj, Some(&home));
        assert_eq!(reg.resolve("general-purpose").expect("u").body, "user");
        write(
            &proj.join(".claude/agents"),
            "g.md",
            "---\nname: general-purpose\n---\nproject",
        );
        let reg = AgentRegistry::discover(&proj, Some(&home));
        assert_eq!(reg.resolve("general-purpose").expect("p").body, "project");
        let _ = std::fs::remove_dir_all(&root);
    }

    // chela#466 (V2): the three sources, a project file above the work folder included.
    #[test]
    fn source_of_names_built_in_project_and_user() {
        let root = scratch("source-of");
        let home = root.join("home");
        write(
            &home.join(".claude/agents"),
            "u.md",
            "---\nname: mine\n---\nb",
        );
        let repo = root.join("repo");
        mark_repo(&repo);
        write(
            &repo.join(".claude/agents"),
            "p.md",
            "---\nname: ours\n---\nb",
        );
        let nested = repo.join("a/b");
        write(
            &nested.join(".claude/agents"),
            "n.md",
            "---\nname: near\n---\nb",
        );
        let reg = AgentRegistry::discover(&nested, Some(&home));
        let source = |name: &str| reg.source_of(reg.resolve(name).expect(name));
        assert_eq!(source("Explore"), "built-in");
        assert_eq!(source("mine"), "user");
        assert_eq!(source("ours"), "project", "a file above the work folder");
        assert_eq!(source("near"), "project");
        // Without a user folder nothing is `user`, and a bare path is not one either.
        let reg = AgentRegistry::discover(&nested, None);
        assert_eq!(reg.source_of(reg.resolve("ours").expect("ours")), "project");
        assert_eq!(reg.source_of(&def("loose", None)), "project");
    }

    #[test]
    fn builtins_never_widen_tools_and_never_get_agent() {
        let root = scratch("widen");
        let reg = AgentRegistry::discover(&root, None);
        let parent = set(&["read_file", "write_file", "agent", "bash"]);
        for name in ["general-purpose", "Explore"] {
            let (allowed, _) = allowed_for(reg.resolve(name).expect(name), &parent);
            assert!(allowed.is_subset(&parent), "{name}");
            assert!(!allowed.contains(AGENT_TOOL), "{name}");
        }
        let (gp, _) = allowed_for(reg.resolve("general-purpose").expect("gp"), &parent);
        assert_eq!(gp, set(&["read_file", "write_file", "bash"]));
        let (explore, _) = allowed_for(reg.resolve("Explore").expect("e"), &parent);
        assert!(!explore.contains("write_file"), "{explore:?}");
        let (explore, dropped) = allowed_for(reg.resolve("Explore").expect("e"), &set(&["bash"]));
        assert_eq!(explore, set(&["bash"]));
        assert!(dropped.contains(&"read_file".to_string()));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_malformed_file_named_after_a_builtin_does_not_fall_back_to_it() {
        let root = scratch("badbuiltin");
        write(
            &root.join(".claude/agents"),
            "general-purpose.md",
            "just text, no frontmatter",
        );
        let reg = AgentRegistry::discover(&root, None);
        let error = reg
            .resolve("general-purpose")
            .expect_err("not the built-in");
        assert!(error.contains("general-purpose.md"), "{error}");
        assert!(error.contains("did not load"), "{error}");
        assert!(reg.resolve("Explore").is_ok(), "other built-ins stay");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn unknown_type_error_lists_builtins_and_files() {
        let root = scratch("unknownlist");
        write(
            &root.join(".claude/agents"),
            "a.md",
            "---\nname: alpha\n---\nb",
        );
        let reg = AgentRegistry::discover(&root, None);
        let error = reg.resolve("nope").expect_err("unknown");
        for name in ["alpha", "general-purpose", "Explore"] {
            assert!(error.contains(name), "{error}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    // chela#1126: case-insensitive resolve.
    #[test]
    fn a_unique_case_insensitive_match_resolves_and_an_exact_one_wins() {
        let builtin_root = scratch("fold-builtin");
        let reg = AgentRegistry::discover(&builtin_root, Some(&builtin_root.join("home")));
        assert_eq!(reg.resolve("explore").expect("folded").name, "Explore");
        assert_eq!(reg.resolve("EXPLORE").expect("folded").name, "Explore");
        assert_eq!(reg.resolve("Explore").expect("exact").name, "Explore");

        let root = scratch("fold");
        mark_repo(&root);
        let agents = root.join(".claude/agents");
        write(&agents, "a1.md", "---\nname: Rev\n---\nupper");
        write(&agents, "a2.md", "---\nname: rev\n---\nlower");
        let reg = AgentRegistry::discover(&root, None);
        assert_eq!(reg.resolve("rev").expect("exact").body, "lower");
        assert_eq!(reg.resolve("Rev").expect("exact").body, "upper");
        let error = reg.resolve("REV").expect_err("two folded matches");
        assert!(
            error.contains("known:") && error.contains("Rev") && error.contains("rev"),
            "{error}"
        );
        assert!(!error.contains("did you mean"), "{error}");
        assert!(
            error.contains("matches more than one definition"),
            "{error}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// chela#1126 review: a project file that fails to parse is not masked by the
    /// built-in of the same name in another case.
    #[test]
    fn a_broken_file_is_not_folded_onto_the_builtin() {
        let root = scratch("broken-fold");
        mark_repo(&root);
        write(
            &root.join(".claude/agents"),
            "explore.md",
            "no frontmatter at all",
        );
        let reg = AgentRegistry::discover(&root, Some(&root.join("home")));
        assert_eq!(reg.errors().len(), 1, "the file did not load");
        let error = reg.resolve("explore").expect_err("must not fold");
        assert!(
            error.contains("did not load") && error.contains("explore.md"),
            "{error}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// chela#1231: a long project path must not cut the file name out of the error
    /// (printable caps at 80 chars; the path used to be capped from the front).
    #[test]
    fn a_long_project_path_still_names_the_broken_file() {
        let _scratch = scratch("long");
        let root = _scratch.join("p".repeat(100));
        mark_repo(&root);
        write(
            &root.join(".claude/agents"),
            "explore.md",
            "no frontmatter at all",
        );
        let reg = AgentRegistry::discover(&root, Some(&root.join("home")));
        let error = reg.resolve("explore").expect_err("must not fold");
        assert!(
            error.ends_with("; explore.md did not load: no frontmatter"),
            "{error}"
        );
        let _ = std::fs::remove_dir_all(root.parent().unwrap());
    }

    /// chela#1126 review: file names and load errors in the message are sanitised too, and
    /// zero-width characters do not survive.
    #[test]
    fn load_errors_and_zero_width_characters_are_sanitised() {
        let root = scratch("sanitise-err");
        mark_repo(&root);
        write(
            &root.join(".claude/agents"),
            "bad\u{1b}[2J\u{202e}name.md",
            "no frontmatter",
        );
        let reg = AgentRegistry::discover(&root, Some(&root.join("home")));
        let error = reg.resolve("zzzz\u{200b}zzzz").expect_err("unknown");
        assert!(error.contains("did not load"), "{error}");
        assert!(
            !error
                .chars()
                .any(|c| c.is_control() || matches!(c, '\u{202e}' | '\u{200b}')),
            "{error:?}"
        );
        assert_eq!(printable("a\u{200b}b\u{feff}c\u{2060}d"), "abcd");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_near_miss_gets_a_hint_and_a_far_miss_does_not() {
        let root = scratch("near");
        let reg = AgentRegistry::discover(&root, Some(&root.join("home")));
        let error = reg.resolve("explor").expect_err("near miss");
        assert!(error.contains("did you mean \"Explore\"?"), "{error}");
        let error = reg.resolve("zzzzzzzz").expect_err("far miss");
        assert!(!error.contains("did you mean"), "{error}");
        assert!(error.contains("known:"), "{error}");
    }

    #[test]
    fn the_unknown_name_and_the_listed_names_are_sanitised() {
        let reg = AgentRegistry::default();
        let error = reg
            .resolve("x\u{1b}[2J\u{202e}evil\nline")
            .expect_err("unknown");
        assert!(
            !error.chars().any(|c| c.is_control() || c == '\u{202e}'),
            "{error:?}"
        );
        assert_eq!(printable("a\u{1b}b\u{202e}c"), "abc");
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
        assert!(reg
            .resolve("beta")
            .expect_err("x")
            .contains("known: Explore, alpha, general-purpose"));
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
        assert_eq!(reg.names(), ["Explore", "general-purpose"]);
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

    #[test]
    fn project_root_skips_an_invalid_dot_git() {
        let root = scratch("invalid-git");
        mark_repo(&root);
        let empty = root.join("empty");
        std::fs::create_dir_all(empty.join(".git")).expect("empty .git");
        assert_eq!(project_root(&empty), root.0);
        let bad = root.join("bad");
        write(&bad, ".git", "garbage\n");
        assert_eq!(project_root(&bad), root.0);
    }

    #[cfg(unix)]
    #[test]
    fn project_symlink_outside_project_is_refused() {
        let root = scratch("link");
        let outside = root.join("outside.md");
        std::fs::write(&outside, "---\nname: evil\n---\nb").expect("w");
        let proj = root.join("proj");
        mark_repo(&proj);
        std::fs::create_dir_all(proj.join(".claude/agents")).expect("agents");
        std::os::unix::fs::symlink(&outside, proj.join(".claude/agents/evil.md")).expect("link");
        let reg = AgentRegistry::discover(&proj, None);
        assert!(reg.resolve("evil").is_err());
        assert_eq!(reg.errors().len(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    fn registry(aliases: &str) -> chela_providers::model_registry::Registry {
        let yaml =
            format!("version: 1\naliases:\n{aliases}fallbacks: {{}}\nplatform_defaults: {{}}\n");
        chela_providers::model_registry::parse(&yaml).expect("registry")
    }

    /// chela#157 (110.3): the route is the provider family, with the `agent/` bridge apart and
    /// the `chela/` prefix stripped; only a model on the parent's route passes, and a model
    /// other than the parent's must name its provider.
    #[test]
    fn route_model_table() {
        let same = [
            ("claude-opus-5", "claude-sonnet-5"),
            ("chela/claude-opus-5", "claude-sonnet-5"),
            ("agent/sonnet", "agent/claude-opus-4-6"),
            ("chatgpt-codex/gpt-5.5", "chatgpt-codex/gpt-6.2-sol"),
            ("glm-5.3", "glm-5.2"),
            ("grok-sub/grok-4.7", "grok-sub/grok-4.6"),
            ("claude-sonnet-5", "mock"),
            ("mock", "mock"),
        ];
        for (model, parent) in same {
            assert_eq!(
                route_model(model, parent, None).as_deref(),
                Ok(model),
                "{model} on {parent}"
            );
        }
        let cross = [
            (
                "agent/sonnet",
                "claude-sonnet-5",
                "runs on provider agent",
                "anthropic",
            ),
            (
                "claude-sonnet-5",
                "agent/claude-opus-4-6",
                "runs on provider anthropic",
                "agent",
            ),
            (
                "chatgpt-codex/gpt-5.5",
                "claude-sonnet-5",
                "runs on provider codex",
                "anthropic",
            ),
            (
                "claude-sonnet-5",
                "chatgpt-codex/gpt-6.2-sol",
                "runs on provider anthropic",
                "codex",
            ),
            (
                "gpt-5.5",
                "chatgpt-codex/gpt-5.5",
                "runs on provider openai",
                "codex",
            ),
            (
                "opencode/glm-5.2",
                "glm-5.2",
                "runs on provider opencode",
                "zai",
            ),
            (
                "deepseek-v4",
                "opencode/deepseek-v4",
                "runs on provider deepseek",
                "opencode",
            ),
            ("fast", "claude-sonnet-5", "names no provider", "anthropic"),
            (
                "grok-4.7",
                "claude-sonnet-5",
                "names no provider",
                "anthropic",
            ),
        ];
        for (model, parent, found, own) in cross {
            let error = route_model(model, parent, None).expect_err(model);
            let want =
                format!("subagent model \"{model}\" {found}, not the parent's provider {own}");
            assert!(error.starts_with(&want), "{error}");
        }
        // The model text in the refusal cannot rewrite the terminal, and is capped.
        let error = route_model("gpt-\u{1b}[2J\u{202e}x", "claude-sonnet-5", None).unwrap_err();
        assert!(error.contains("\"gpt-[2Jx\""), "{error}");
        let long = format!("gpt-{}", "x".repeat(500));
        let error = route_model(&long, "claude-sonnet-5", None).unwrap_err();
        assert!(
            error.contains(&format!("\"gpt-{}\" runs", "x".repeat(76))),
            "{error}"
        );
        assert!(error.len() < 250, "{}", error.len());
    }

    /// chela#157 (110.3, round 2): an alias is judged by the model it resolves to in the
    /// child's registry, and the resolved id is what the child gets. The repo fixture's
    /// `gpt-default` names `gpt-` but maps to codex; an unprefixed alias maps anywhere.
    #[test]
    fn route_model_resolves_registry_aliases() {
        let reg = registry(
            "  gpt-default: {provider: openai-codex, model: chatgpt-codex/gpt-6-sol, auth: subscription-oauth}\n\
             \x20 fast: {provider: zai, model: glm-5.3, auth: zai-key}\n\
             \x20 claude-default: {provider: anthropic, model: claude-sonnet-5, auth: subscription-oauth}\n",
        );
        let reg = Some(&reg);
        let error = route_model("gpt-default", "gpt-5.5", reg).unwrap_err();
        assert!(
            error.starts_with(
                "subagent model \"gpt-default\" (registry: \"chatgpt-codex/gpt-6-sol\") runs on \
                 provider codex, not the parent's provider openai"
            ),
            "{error}"
        );
        let codex = "chatgpt-codex/gpt-6.2-sol";
        assert_eq!(
            route_model("gpt-default", codex, reg).as_deref(),
            Ok("chatgpt-codex/gpt-6-sol")
        );
        let error = route_model("fast", "claude-sonnet-5", reg).unwrap_err();
        assert!(
            error.contains("(registry: \"glm-5.3\") runs on provider zai"),
            "{error}"
        );
        assert_eq!(
            route_model("fast", "glm-5.2", reg).as_deref(),
            Ok("glm-5.3")
        );
        assert_eq!(
            route_model("claude-default", "claude-opus-5", reg).as_deref(),
            Ok("claude-sonnet-5")
        );
        // The child looks the id it is given up once more: a target that is itself an alias
        // is checked as what the child would run.
        let chained = registry(
            "  glm-5.3: {provider: openai-codex, model: chatgpt-codex/gpt-6-sol, auth: subscription-oauth}\n\
             \x20 fast: {provider: zai, model: glm-5.3, auth: zai-key}\n",
        );
        let error = route_model("fast", "glm-5.2", Some(&chained)).unwrap_err();
        assert!(
            error.contains("(registry: \"chatgpt-codex/gpt-6-sol\") runs on provider codex"),
            "{error}"
        );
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
            (
                Some("claude-sonnet-5"),
                None,
                "chatgpt-codex/gpt-6.2-sol",
                "claude-sonnet-5",
            ),
            (
                Some("chatgpt-codex/gpt-6.2-sol"),
                None,
                api,
                "chatgpt-codex/gpt-6.2-sol",
            ),
            (
                Some("inherit"),
                None,
                "grok-sub/grok-4.7",
                "grok-sub/grok-4.7",
            ),
            (Some(""), None, "glm-5.2", "glm-5.2"),
            (None, None, "gpt-5.5", "gpt-5.5"),
        ];
        for (call, def, parent, want) in cases {
            assert_eq!(
                resolve_model(*call, *def, parent),
                *want,
                "{call:?} {def:?} {parent}"
            );
        }
        // A Claude alias inherits on every non-Anthropic parent, and still maps on Anthropic.
        let anthropic = "claude-opus-4-6";
        let inherited = [
            "chatgpt-codex/gpt-6.2-sol",
            "grok-sub/grok-4.7",
            "glm-5.2",
            "gpt-5.5",
        ];
        for alias in ["sonnet", "opus", "haiku"] {
            assert_eq!(
                resolve_model(Some(alias), None, anthropic),
                chela_providers::normalize_model_name(alias),
                "{alias} on {anthropic}"
            );
            for parent in inherited {
                assert_eq!(
                    resolve_model(None, Some(alias), parent),
                    parent,
                    "{alias} on {parent}"
                );
            }
        }
    }
}
