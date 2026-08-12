//! Skill/slash-command discovery.
//!
//! Walks directories upward from the working directory to find skill files:
//! - `.claude/commands/*.md` — flat skills (name = file stem)
//! - `.claude/commands/{dir}/*.md` — namespaced skills (`{dir}:{file}`)
//! - `.claude/skills/*/SKILL.md` — skill packages (name = parent dir name)
//!
//! Written fresh for chela#187. No upstream equivalent — Claude Code loads
//! skills through a separate path that chela does not share.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// A single discovered skill definition.
#[derive(Debug, Clone)]
pub struct SkillDef {
    /// Skill name, e.g. `"prp-core:prp-plan"` or `"recap"`.
    pub name: String,
    /// Description extracted from YAML frontmatter, or a default.
    pub description: String,
    /// Absolute path to the markdown file.
    pub file_path: PathBuf,
}

/// Registry of discovered skills, keyed by name.
#[derive(Debug, Clone)]
pub struct SkillRegistry {
    skills: HashMap<String, SkillDef>,
}

impl SkillRegistry {
    /// Walk directories upward from `cwd` to the project root.
    ///
    /// Stops at the nearest `.git` directory (project boundary) rather than
    /// walking to the filesystem root — prevents leaking skill files from
    /// parent directories outside the workspace.
    #[must_use]
    pub fn discover(cwd: &Path) -> Self {
        let mut skills = HashMap::new();
        let root = find_project_root(cwd);
        let mut dir = Some(cwd as &Path);
        while let Some(current) = dir {
            discover_in_dir(current, &mut skills, &root);
            if current == root {
                break;
            }
            dir = current.parent();
        }
        Self { skills }
    }

    /// Look up a skill by name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&SkillDef> {
        self.skills.get(name)
    }

    /// Whether zero skills were found.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.skills.is_empty()
    }

    /// Number of discovered skills.
    #[must_use]
    pub fn len(&self) -> usize {
        self.skills.len()
    }

    /// Sorted list of skill names, for deterministic prompt output.
    #[must_use]
    pub fn skill_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.skills.keys().map(String::as_str).collect();
        names.sort_unstable();
        names
    }

    /// Sorted list of `(name, first_line_of_description)` pairs.
    #[must_use]
    pub fn summaries(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = self
            .skills
            .iter()
            .map(|(name, def)| {
                let desc = def.description.lines().next().unwrap_or("").to_string();
                (name.clone(), desc)
            })
            .collect();
        out.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

/// Find the project root (nearest directory containing `.git`), or fall back to `cwd`.
fn find_project_root(cwd: &Path) -> PathBuf {
    let mut dir = Some(cwd);
    while let Some(current) = dir {
        if current.join(".git").exists() {
            return current.to_path_buf();
        }
        dir = current.parent();
    }
    cwd.to_path_buf()
}

/// Verify a path resolves within the project root (symlink confinement).
fn is_confined(path: &Path, root: &Path) -> bool {
    // Check the symlink's containing directory, not its resolved target.
    // PRP commands are symlinks (.claude/commands/prp-core/prp-plan.md →
    // prp-framework/adapters/...) — the symlink itself is inside the project
    // even though the target is not. Checking parent keeps these discoverable
    // while still rejecting symlinks planted outside the project tree (#249).
    let check = path.parent().unwrap_or(path);
    check
        .canonicalize()
        .ok()
        .and_then(|canonical| root.canonicalize().ok().map(|r| canonical.starts_with(r)))
        .unwrap_or(false)
}

/// Discover skills in a single directory's `.claude/commands/` and `.claude/skills/`.
///
/// Uses `entry` API so that closer-to-cwd skills (discovered first) shadow
/// identically-named skills found in parent directories. Skill files that
/// resolve outside `root` (e.g. symlinks) are rejected.
fn discover_in_dir(dir: &Path, skills: &mut HashMap<String, SkillDef>, root: &Path) {
    // 1. .claude/commands/*.md — flat skills
    let commands_dir = dir.join(".claude").join("commands");
    if commands_dir.is_dir() {
        match std::fs::read_dir(&commands_dir) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_file() && has_md_extension(&path) && is_confined(&path, root) {
                        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                            let name = stem.to_string();
                            skills.entry(name.clone()).or_insert_with(|| {
                                let description = read_frontmatter_description(&path);
                                SkillDef {
                                    name,
                                    description,
                                    file_path: path,
                                }
                            });
                        }
                    } else if path.is_dir() {
                        // 2. .claude/commands/{dir}/*.md — namespaced skills
                        let ns = match path.file_name().and_then(|s| s.to_str()) {
                            Some(ns) => ns.to_string(),
                            None => continue,
                        };
                        match std::fs::read_dir(&path) {
                            Ok(sub_entries) => {
                                for sub_entry in sub_entries.flatten() {
                                    let sub_path = sub_entry.path();
                                    if sub_path.is_file()
                                        && has_md_extension(&sub_path)
                                        && is_confined(&sub_path, root)
                                    {
                                        if let Some(stem) =
                                            sub_path.file_stem().and_then(|s| s.to_str())
                                        {
                                            let name = format!("{ns}:{stem}");
                                            skills.entry(name.clone()).or_insert_with(|| {
                                                let description =
                                                    read_frontmatter_description(&sub_path);
                                                SkillDef {
                                                    name,
                                                    description,
                                                    file_path: sub_path,
                                                }
                                            });
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!(
                                    "[skills] warning: could not read {}: {e}",
                                    path.display()
                                );
                            }
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!(
                    "[skills] warning: could not read {}: {e}",
                    commands_dir.display()
                );
            }
        }
    }

    // 3. .claude/skills/*/SKILL.md — skill packages
    let skills_dir = dir.join(".claude").join("skills");
    if skills_dir.is_dir() {
        match std::fs::read_dir(&skills_dir) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        let skill_file = path.join("SKILL.md");
                        if skill_file.is_file() && is_confined(&skill_file, root) {
                            if let Some(dir_name) = path.file_name().and_then(|s| s.to_str()) {
                                let name = dir_name.to_string();
                                skills.entry(name.clone()).or_insert_with(|| {
                                    let description = read_frontmatter_description(&skill_file);
                                    SkillDef {
                                        name,
                                        description,
                                        file_path: skill_file,
                                    }
                                });
                            }
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!(
                    "[skills] warning: could not read {}: {e}",
                    skills_dir.display()
                );
            }
        }
    }
}

/// Check if a path has a `.md` extension (case-insensitive).
fn has_md_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
}

/// Extract the `description` field from YAML frontmatter delimited by `---` fences.
///
/// Falls back to a generic description if no frontmatter or no description field.
fn read_frontmatter_description(path: &Path) -> String {
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "[skills] warning: could not read {} for description ({e}); using default",
                path.display()
            );
            return "A skill command.".to_string();
        }
    };
    parse_frontmatter_description(&content).unwrap_or_else(|| "A skill command.".to_string())
}

/// Parse YAML frontmatter between `---` fences and extract the `description` field.
///
/// Minimal parser — no YAML library dependency. Handles the common case of
/// `description: some text` or `description: "some text"`.
fn parse_frontmatter_description(content: &str) -> Option<String> {
    let trimmed = content.trim_start();
    if !trimmed.starts_with("---") {
        return None;
    }
    // Skip the opening `---` line
    let after_open = &trimmed[3..];
    let after_open = after_open.strip_prefix('\n').unwrap_or(after_open);

    // Find the closing `---`
    let closing = after_open.find("\n---")?;
    let frontmatter = &after_open[..closing];

    // Look for `description:` line
    for line in frontmatter.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("description:") {
            let value = rest.trim();
            // Strip surrounding quotes if present
            let value = value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
                .unwrap_or(value);
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Create a unique temp dir for a test, scoped by test name + PID.
    fn test_dir(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("chela-skills-test-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn empty_directory_yields_empty_registry() {
        let dir = test_dir("empty");
        let registry = SkillRegistry::discover(&dir);
        assert!(registry.is_empty());
        assert_eq!(registry.len(), 0);
        assert!(registry.skill_names().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn discovers_flat_commands() {
        let dir = test_dir("flat");
        let commands = dir.join(".claude").join("commands");
        fs::create_dir_all(&commands).unwrap();
        fs::write(
            commands.join("recap.md"),
            "---\ndescription: Session recap\n---\n# Recap\nDo recap.",
        )
        .unwrap();
        fs::write(commands.join("ping.md"), "# Ping\nSend a ping.").unwrap();

        let registry = SkillRegistry::discover(&dir);
        assert_eq!(registry.len(), 2);
        assert!(registry.get("recap").is_some());
        assert!(registry.get("ping").is_some());
        assert_eq!(registry.get("recap").unwrap().description, "Session recap");
        assert_eq!(
            registry.get("ping").unwrap().description,
            "A skill command."
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn discovers_namespaced_commands() {
        let dir = test_dir("ns");
        let ns_dir = dir.join(".claude").join("commands").join("prp-core");
        fs::create_dir_all(&ns_dir).unwrap();
        fs::write(
            ns_dir.join("prp-plan.md"),
            "---\ndescription: Create implementation plan\n---\n# Plan",
        )
        .unwrap();
        fs::write(
            ns_dir.join("prp-review.md"),
            "---\ndescription: Review code\n---\n# Review",
        )
        .unwrap();

        let registry = SkillRegistry::discover(&dir);
        assert_eq!(registry.len(), 2);
        assert!(registry.get("prp-core:prp-plan").is_some());
        assert!(registry.get("prp-core:prp-review").is_some());
        assert_eq!(
            registry.get("prp-core:prp-plan").unwrap().description,
            "Create implementation plan"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn discovers_skill_packages() {
        let dir = test_dir("pkg");
        let skill_dir = dir.join(".claude").join("skills").join("dataviz");
        fs::create_dir_all(&skill_dir).unwrap();
        fs::write(
            skill_dir.join("SKILL.md"),
            "---\ndescription: 'Data visualization guide'\n---\n# DataViz",
        )
        .unwrap();

        let registry = SkillRegistry::discover(&dir);
        assert_eq!(registry.len(), 1);
        let skill = registry.get("dataviz").unwrap();
        assert_eq!(skill.description, "Data visualization guide");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn skill_names_are_sorted() {
        let dir = test_dir("sorted");
        let commands = dir.join(".claude").join("commands");
        fs::create_dir_all(&commands).unwrap();
        fs::write(commands.join("zebra.md"), "# Z").unwrap();
        fs::write(commands.join("alpha.md"), "# A").unwrap();
        fs::write(commands.join("mid.md"), "# M").unwrap();

        let registry = SkillRegistry::discover(&dir);
        assert_eq!(registry.skill_names(), vec!["alpha", "mid", "zebra"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_md_files_are_ignored() {
        let dir = test_dir("nonmd");
        let commands = dir.join(".claude").join("commands");
        fs::create_dir_all(&commands).unwrap();
        fs::write(commands.join("valid.md"), "# Valid").unwrap();
        fs::write(commands.join("ignored.txt"), "not a skill").unwrap();
        fs::write(commands.join("also_ignored.rs"), "not a skill").unwrap();

        let registry = SkillRegistry::discover(&dir);
        assert_eq!(registry.len(), 1);
        assert!(registry.get("valid").is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn frontmatter_without_description_uses_default() {
        let content = "---\ntitle: Something\nauthor: Me\n---\n# Body";
        assert_eq!(parse_frontmatter_description(content), None);
    }

    #[test]
    fn frontmatter_with_quoted_description() {
        let content = "---\ndescription: \"Quoted description here\"\n---\n# Body";
        assert_eq!(
            parse_frontmatter_description(content),
            Some("Quoted description here".to_string())
        );
    }

    #[test]
    fn frontmatter_with_single_quoted_description() {
        let content = "---\ndescription: 'Single quoted'\n---\n# Body";
        assert_eq!(
            parse_frontmatter_description(content),
            Some("Single quoted".to_string())
        );
    }

    #[test]
    fn no_frontmatter_returns_none() {
        let content = "# Just a heading\nSome body text.";
        assert_eq!(parse_frontmatter_description(content), None);
    }

    #[test]
    fn closer_directory_shadows_parent() {
        let dir = test_dir("shadow");
        let parent_cmds = dir.join(".claude").join("commands");
        fs::create_dir_all(&parent_cmds).unwrap();
        fs::write(
            parent_cmds.join("recap.md"),
            "---\ndescription: Parent recap\n---\n# Parent",
        )
        .unwrap();

        let child = dir.join("sub");
        fs::create_dir_all(&child).unwrap();
        let child_cmds = child.join(".claude").join("commands");
        fs::create_dir_all(&child_cmds).unwrap();
        fs::write(
            child_cmds.join("recap.md"),
            "---\ndescription: Child recap\n---\n# Child",
        )
        .unwrap();

        let registry = SkillRegistry::discover(&child);
        assert_eq!(registry.len(), 1);
        assert_eq!(registry.get("recap").unwrap().description, "Child recap");
        let _ = fs::remove_dir_all(&dir);
    }
}
