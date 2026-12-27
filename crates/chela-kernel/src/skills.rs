//! Skill/slash-command discovery.
//!
//! Walks directories upward from the working directory to find skill files:
//! - `.claude/commands/*.md` — flat skills (name = file stem)
//! - `.claude/commands/{dir}/*.md` — namespaced skills (`{dir}:{file}`)
//! - `.claude/skills/*/SKILL.md` — skill packages (name = parent dir name)
//!
//! Written fresh for chela#187. No upstream equivalent — Claude Code loads
//! skills through a separate path that chela does not share.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

fn dirs_next_home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

/// Where a filesystem skill was discovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkillSource {
    ProjectCommands,
    ProjectSkills,
}

impl SkillSource {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProjectCommands => "project_commands",
            Self::ProjectSkills => "project_skills",
        }
    }
}

/// A single discovered skill definition.
#[derive(Debug, Clone)]
pub struct SkillDef {
    pub source: SkillSource,
    /// Skill name, e.g. `"prp-core:prp-plan"` or `"recap"`.
    pub name: String,
    /// Description extracted from YAML frontmatter, or a default.
    pub description: String,
    /// Absolute path to the markdown file.
    pub file_path: PathBuf,
    /// Usage hint from frontmatter, e.g. `"<agent> \"<question>\""`.
    pub argument_hint: Option<String>,
    /// How many directories above the working directory this skill was found in (0 = cwd).
    pub dir_depth: usize,
}

/// chela#45: the syntax a skill name must have to be listed, toggled or stored in
/// `disabled_skills`: a lowercase letter or digit first, then `[a-z0-9:_-]`, at most 64 bytes.
#[must_use]
pub fn valid_skill_name(name: &str) -> bool {
    let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let mut bytes = name.bytes();
    name.len() <= 64
        && bytes.next().is_some_and(alnum)
        && bytes.all(|b| alnum(b) || matches!(b, b':' | b'_' | b'-'))
}

/// Registry of discovered skills, keyed by name.
#[derive(Debug, Clone, Default)]
pub struct SkillRegistry {
    skills: HashMap<String, SkillDef>,
    /// chela#45: names removed by [`Self::without`], kept so a lookup can tell "disabled" from "unknown".
    disabled: BTreeSet<String>,
}

impl SkillRegistry {
    /// Walk directories upward from `cwd` to the project root.
    ///
    /// Stops at the nearest valid repository marker (a `.git` directory or a `gitdir:` gitfile,
    /// see `chela_policy::repo_root`; project boundary) rather than
    /// walking to the filesystem root — prevents leaking skill files from
    /// parent directories outside the workspace.
    #[must_use]
    pub fn discover(cwd: &Path) -> Self {
        Self::discover_with(cwd, &mut |line| chela_transport::feprintln!("{line}"))
    }

    /// [`Self::discover`] with each unreadable-path warning handed to `warn` instead of stderr
    /// (chela#45: `chela skills` prints no path).
    #[must_use]
    pub fn discover_with(cwd: &Path, warn: &mut dyn FnMut(String)) -> Self {
        let mut skills = HashMap::new();
        let root = find_project_root(cwd);
        let mut dir = Some(cwd as &Path);
        let mut depth = 0;
        while let Some(current) = dir {
            discover_in_dir(current, &mut skills, &root, depth, warn);
            depth += 1;
            if current == root {
                break;
            }
            dir = current.parent();
        }
        Self {
            skills,
            disabled: BTreeSet::new(),
        }
    }

    /// chela#45: drop the named skills (a file stays untouched) and remember them.
    #[must_use]
    pub fn without(mut self, disabled: &BTreeSet<String>) -> Self {
        self.skills.retain(|name, _| !disabled.contains(name));
        self.disabled.clone_from(disabled);
        self
    }

    /// chela#45: whether `name` was switched off by [`Self::without`].
    #[must_use]
    pub fn is_disabled(&self, name: &str) -> bool {
        self.disabled.contains(name)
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

    /// Total discovered count and the syntax-checked names and sources safe for startup metadata.
    #[must_use]
    pub fn listing(&self) -> (usize, Vec<(String, SkillSource)>) {
        let entries = self
            .skill_names()
            .into_iter()
            .filter(|name| valid_skill_name(name))
            .map(|name| (name.to_owned(), self.skills[name].source))
            .collect();
        (self.len(), entries)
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

/// Find the project root (nearest directory with a valid `.git` marker), or fall back to `cwd`.
fn find_project_root(cwd: &Path) -> PathBuf {
    // An unreadable marker (Err) falls back to `cwd`: narrower than walking past it (chela#68).
    chela_policy::repo_root::find_repo_root(cwd)
        .ok()
        .flatten()
        .unwrap_or_else(|| cwd.to_path_buf())
}

/// Verify a path resolves within the project root (symlink confinement).
fn is_confined(path: &Path, root: &Path) -> bool {
    let Some(root_canon) = root.canonicalize().ok() else {
        return false;
    };
    let parent = path.parent().unwrap_or(path);
    let parent_ok = parent
        .canonicalize()
        .ok()
        .is_some_and(|c| c.starts_with(&root_canon));
    if !parent_ok {
        return false;
    }
    if !path.is_symlink() {
        return true;
    }
    match path.canonicalize().ok() {
        Some(target) => {
            if target.starts_with(&root_canon) {
                return true;
            }
            let home = dirs_next_home();
            if let Some(h) = home {
                let repos = h.join("repos");
                if target.starts_with(&repos) {
                    return true;
                }
            }
            false
        }
        None => false,
    }
}

/// Discover skills in a single directory's `.claude/commands/` and `.claude/skills/`.
///
/// Uses `entry` API so that closer-to-cwd skills (discovered first) shadow
/// identically-named skills found in parent directories. Skill files that
/// resolve outside `root` (e.g. symlinks) are rejected.
fn discover_in_dir(
    dir: &Path,
    skills: &mut HashMap<String, SkillDef>,
    root: &Path,
    dir_depth: usize,
    warn: &mut dyn FnMut(String),
) {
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
                                let fm = read_frontmatter(&path, warn);
                                SkillDef {
                                    name,
                                    description: fm.description,
                                    file_path: path,
                                    source: SkillSource::ProjectCommands,
                                    argument_hint: fm.argument_hint,
                                    dir_depth,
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
                                                let fm = read_frontmatter(&sub_path, warn);
                                                SkillDef {
                                                    name,
                                                    description: fm.description,
                                                    file_path: sub_path,
                                                    source: SkillSource::ProjectCommands,
                                                    argument_hint: fm.argument_hint,
                                                    dir_depth,
                                                }
                                            });
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                warn(unreadable(&path, &format!(": {e}")));
                            }
                        }
                    }
                }
            }
            Err(e) => {
                warn(unreadable(&commands_dir, &format!(": {e}")));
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
                    // chela#45: `skills import` stages in `.chela-import-*`; a leftover is no skill.
                    let staged = entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with(".chela-import-");
                    if path.is_dir() && !staged {
                        let skill_file = path.join("SKILL.md");
                        if skill_file.is_file() && is_confined(&skill_file, root) {
                            if let Some(dir_name) = path.file_name().and_then(|s| s.to_str()) {
                                let name = dir_name.to_string();
                                skills.entry(name.clone()).or_insert_with(|| {
                                    let fm = read_frontmatter(&skill_file, warn);
                                    SkillDef {
                                        name,
                                        description: fm.description,
                                        file_path: skill_file,
                                        source: SkillSource::ProjectSkills,
                                        argument_hint: fm.argument_hint,
                                        dir_depth,
                                    }
                                });
                            }
                        }
                    }
                }
            }
            Err(e) => {
                warn(unreadable(&skills_dir, &format!(": {e}")));
            }
        }
    }
}

/// chela#541: the warning for an unreadable skill path, on one clean line: a cloned project
/// names these files, so a control, bidi or zero-width character in the path or the error
/// becomes a space ([`crate::callback::one_line`]); an ordinary path prints as it is.
fn unreadable(path: &Path, why: &str) -> String {
    let line = format!("[skills] warning: could not read {}{why}", path.display());
    crate::callback::one_line(&line).into_owned()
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
struct SkillFrontmatter {
    description: String,
    argument_hint: Option<String>,
}

fn read_frontmatter(path: &Path, warn: &mut dyn FnMut(String)) -> SkillFrontmatter {
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) => {
            warn(unreadable(
                path,
                &format!(" for description ({e}); using default"),
            ));
            return SkillFrontmatter {
                description: "A skill command.".to_string(),
                argument_hint: None,
            };
        }
    };
    parse_frontmatter(&content)
}

fn parse_frontmatter(content: &str) -> SkillFrontmatter {
    let default = SkillFrontmatter {
        description: "A skill command.".to_string(),
        argument_hint: None,
    };
    let trimmed = content.trim_start();
    if !trimmed.starts_with("---") {
        return default;
    }
    let after_open = &trimmed[3..];
    let after_open = after_open.strip_prefix('\n').unwrap_or(after_open);
    let Some(closing) = after_open.find("\n---") else {
        return default;
    };
    let frontmatter = &after_open[..closing];

    let mut description = None;
    let mut argument_hint = None;

    for line in frontmatter.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("description:") {
            let value = strip_yaml_quotes(rest.trim());
            if !value.is_empty() {
                description = Some(value.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("argument_hint:") {
            let value = strip_yaml_quotes(rest.trim());
            if !value.is_empty() {
                argument_hint = Some(value.to_string());
            }
        }
    }

    SkillFrontmatter {
        description: description.unwrap_or_else(|| "A skill command.".to_string()),
        argument_hint,
    }
}

fn strip_yaml_quotes(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
        .unwrap_or(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Create a unique temp dir for a test, scoped by test name + PID.
    ///
    /// A `.git` marker makes the dir its own project root: `discover` walks
    /// upward to the nearest `.git`, and on the real box that walk escapes the
    /// temp tree into whatever project the caller ran from — or into `$HOME`'s
    /// own `.claude` when TMPDIR is inside the workspace. The marker pins the
    /// walk so a fixture of 2 skills asserts 2, not 2 plus whatever the host
    /// happens to have installed.
    fn test_dir(label: &str) -> TestDir {
        let dir =
            std::env::temp_dir().join(format!("chela-skills-test-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        fs::write(dir.join(".git"), "gitdir: ../x\n").expect("write .git marker");
        TestDir(dir)
    }

    /// chela#313: removes the fixture on drop, so a panicking test leaves nothing behind.
    struct TestDir(PathBuf);

    impl std::ops::Deref for TestDir {
        type Target = PathBuf;
        fn deref(&self) -> &PathBuf {
            &self.0
        }
    }

    impl AsRef<std::path::Path> for TestDir {
        fn as_ref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn discover_walks_past_an_empty_dot_git_dir() {
        let dir = test_dir("empty-dot-git");
        let commands = dir.join(".claude/commands");
        fs::create_dir_all(&commands).unwrap();
        fs::write(commands.join("plan.md"), "---\ndescription: d\n---\nbody").unwrap();
        let sub = dir.join("sub");
        fs::create_dir_all(sub.join(".git")).unwrap();
        assert_eq!(find_project_root(&sub), *dir);
        assert!(SkillRegistry::discover(&sub).skills.contains_key("plan"));
    }

    #[test]
    fn without_removes_remembers_and_records_depth() {
        let dir = test_dir("without");
        let parent = dir.join(".claude/commands");
        let sub = dir.join("sub");
        let child = sub.join(".claude/commands");
        fs::create_dir_all(&parent).unwrap();
        fs::create_dir_all(&child).unwrap();
        for (home, name) in [(&parent, "gone"), (&parent, "keep"), (&child, "near")] {
            fs::write(
                home.join(format!("{name}.md")),
                "---\ndescription: d\n---\n",
            )
            .unwrap();
        }
        let registry = SkillRegistry::discover(&sub);
        assert_eq!(registry.get("near").unwrap().dir_depth, 0);
        assert_eq!(registry.get("keep").unwrap().dir_depth, 1);
        assert!(!registry.is_disabled("gone"));
        let off: BTreeSet<String> = ["gone".to_owned(), "never-there".to_owned()].into();
        let registry = registry.without(&off);
        assert!(registry.get("gone").is_none() && registry.is_disabled("gone"));
        assert!(registry.is_disabled("never-there") && !registry.is_disabled("keep"));
        assert_eq!(registry.skill_names(), ["keep", "near"]);
        assert_eq!(registry.listing().0, 2);
        assert!(registry.summaries().iter().all(|(name, _)| name != "gone"));
    }

    /// chela#45: `discover_with` hands each unreadable-path warning to the caller, and only there.
    #[cfg(unix)]
    #[test]
    fn discover_with_reports_unreadable_dirs_to_the_callback() {
        use std::os::unix::fs::PermissionsExt;
        let dir = test_dir("warn");
        let commands = dir.join(".claude/commands");
        fs::create_dir_all(&commands).unwrap();
        fs::set_permissions(&commands, fs::Permissions::from_mode(0o000)).unwrap();
        // Running as root reads the directory anyway: nothing to warn about.
        let readable = fs::read_dir(&commands).is_ok();
        let mut warnings = Vec::new();
        let _ = SkillRegistry::discover_with(&dir, &mut |w| warnings.push(w));
        fs::set_permissions(&commands, fs::Permissions::from_mode(0o755)).unwrap();
        if !readable {
            assert_eq!(warnings.len(), 1, "{warnings:?}");
            assert!(warnings[0].starts_with("[skills] warning: could not read "));
        }
    }

    #[test]
    fn valid_skill_name_shape() {
        for ok in ["a", "0x", "prp-core:prp-plan", "a_b-c", &"a".repeat(64)] {
            assert!(valid_skill_name(ok), "{ok}");
        }
        for bad in [
            "",
            "-a",
            "_a",
            ":a",
            "A",
            "a b",
            "a.b",
            "a/b",
            &"a".repeat(65),
        ] {
            assert!(!valid_skill_name(bad), "{bad}");
        }
    }

    #[test]
    fn listing_reports_sources_and_only_safe_names() {
        let dir = test_dir("listing");
        let commands = dir.join(".claude/commands");
        let package = dir.join(".claude/skills/z-package");
        fs::create_dir_all(commands.join("ns")).unwrap();
        fs::create_dir_all(&package).unwrap();
        let description = "---\ndescription: /private/credential-marker\n---\n";
        for name in ["a", "ns/check", "Bad Name", "-flag", "name..secret"] {
            fs::write(commands.join(format!("{name}.md")), description).unwrap();
        }
        fs::write(commands.join(format!("{}.md", "b".repeat(65))), description).unwrap();
        fs::write(package.join("SKILL.md"), description).unwrap();
        // Slash is not a filesystem basename; test that boundary directly.
        let mut registry = SkillRegistry::discover(&dir);
        registry
            .skills
            .insert("../x".into(), registry.skills["a"].clone());
        let (count, entries) = registry.listing();
        assert_eq!(count, 8);
        assert_eq!(
            entries
                .into_iter()
                .map(|(name, source)| (name, source.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("a".to_owned(), "project_commands"),
                ("ns:check".to_owned(), "project_commands"),
                ("z-package".to_owned(), "project_skills")
            ]
        );
        fs::remove_dir_all(dir).unwrap();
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
    fn a_leftover_import_staging_dir_is_not_a_skill() {
        let dir = test_dir("staged");
        for name in [".chela-import-abc123", "real"] {
            let package = dir.join(".claude/skills").join(name);
            fs::create_dir_all(&package).unwrap();
            fs::write(package.join("SKILL.md"), "# S").unwrap();
        }
        let registry = SkillRegistry::discover(&dir);
        assert_eq!(registry.skill_names(), ["real"]);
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
        let fm = parse_frontmatter(content);
        assert_eq!(fm.description, "A skill command.");
        assert_eq!(fm.argument_hint, None);
    }

    #[test]
    fn frontmatter_with_quoted_description() {
        let content = "---\ndescription: \"Quoted description here\"\n---\n# Body";
        let fm = parse_frontmatter(content);
        assert_eq!(fm.description, "Quoted description here");
    }

    #[test]
    fn frontmatter_with_single_quoted_description() {
        let content = "---\ndescription: 'Single quoted'\n---\n# Body";
        let fm = parse_frontmatter(content);
        assert_eq!(fm.description, "Single quoted");
    }

    #[test]
    fn no_frontmatter_returns_default() {
        let content = "# Just a heading\nSome body text.";
        let fm = parse_frontmatter(content);
        assert_eq!(fm.description, "A skill command.");
    }

    #[test]
    fn frontmatter_with_argument_hint() {
        let content =
            "---\ndescription: Send a ping\nargument_hint: '<agent> \"<question>\"'\n---\n# Body";
        let fm = parse_frontmatter(content);
        assert_eq!(fm.description, "Send a ping");
        assert_eq!(fm.argument_hint, Some("<agent> \"<question>\"".to_string()));
    }

    #[test]
    fn frontmatter_argument_hint_unquoted() {
        let content = "---\ndescription: Do thing\nargument_hint: <file> [--flag]\n---\n";
        let fm = parse_frontmatter(content);
        assert_eq!(fm.argument_hint, Some("<file> [--flag]".to_string()));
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

    /// chela#541: an unreadable skill path (a cloned project names these files) and its error
    /// reach the terminal on one line with none of their control, bidi or zero-width
    /// characters; an ordinary path prints exactly as main did.
    #[test]
    fn s541_unreadable_skill_warning_is_one_clean_line() {
        let raw = [
            "\u{1b}[2J",
            "\u{1b}]0;title\u{7}",
            "\u{7}",
            "\r",
            "\n[skills] forged",
            "\u{202e}",
            "\u{200b}",
        ];
        for evil in raw {
            let path = Path::new(".claude")
                .join(format!("sk{evil}ill"))
                .join("SKILL.md");
            for why in [
                ": denied".to_string(),
                format!(" for description ({evil}); x"),
            ] {
                let line = unreadable(&path, &why);
                assert!(
                    line.starts_with("[skills] warning: could not read "),
                    "{line:?}"
                );
                assert!(!line.contains(evil), "raw {evil:?} in {line:?}");
                assert!(!line.chars().any(char::is_control), "{line:?}");
                assert!(!line.contains(['\u{202e}', '\u{200b}']), "{line:?}");
                assert_eq!(line.lines().count(), 1, "{line:?}");
            }
        }
        let plain = Path::new("/home/a b/.claude/commands/ns/ré-cap.md");
        let e = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let main_form = format!("[skills] warning: could not read {}: {e}", plain.display());
        assert_eq!(unreadable(plain, &format!(": {e}")), main_form);
        let main_form = format!(
            "[skills] warning: could not read {} for description ({e}); using default",
            plain.display()
        );
        let why = format!(" for description ({e}); using default");
        assert_eq!(unreadable(plain, &why), main_form);
    }

    /// chela#541: a non-UTF-8 skill file name with an escape in it, as the reviewer of #560
    /// reproduced, is one clean line too.
    #[cfg(unix)]
    #[test]
    fn s541_non_utf8_skill_name_warning_is_one_clean_line() {
        use std::os::unix::ffi::OsStrExt;
        let name = std::ffi::OsStr::from_bytes(b"sk\xff\x1b[31m\r\nfake\x07.md");
        let path = Path::new(".claude").join("commands").join(name);
        let line = unreadable(&path, ": stream did not contain valid UTF-8\u{1b}[0m");
        assert!(!line.chars().any(char::is_control), "{line:?}");
        assert_eq!(line.lines().count(), 1, "{line:?}");
        assert!(line.contains("sk\u{fffd} [31m  fake .md"), "{line:?}");
    }
}
