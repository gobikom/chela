//! Capability ceiling (chela#1388 P3-a1a, invariant I2).
//!
//! **I2 — a child never holds a capability its parent lacks.** This module is admission and
//! render data only: [`Ceiling::admit`] mints a [`Granted`] only if the request is `⊑` the
//! parent's [`Capabilities`] (a field the order does not model fails closed with
//! [`CeilingViolation::Unmodeled`]), and [`Granted::render`] turns it into inert argv and env
//! data ([`PreparedSpawn`]). [`PreparedSpawn::spawn_with`] is the guarded child spawn (P3-a1b,
//! #48); the live launcher still builds child argv itself until P3-b1 wires it.
//!
//! Trust boundary: the ceiling defends against adapter logic bugs and model- or ledger-supplied
//! requests, not against hostile Rust code in this workspace (same as `TaskGuard` and policy).
//! This slice has no budget: money is not an I2 capability here (P3-a2b adds the carve).
//!
//! Paths: a request is compared with the roots the parent already holds and parent roots are
//! never resolved again. P3-a1b must re-check a requested path before exec: the child resolves it
//! again at startup.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};

/// The nested-spawn tool: never granted to a child.
const AGENT_TOOL: &str = "agent";
/// The mailbox tool: granted only through [`Granted::mailbox`], never requested.
const MAILBOX_TOOL: &str = "msg_send";
const PARENT_SESSION_ENV: &str = "CHELA_PARENT_SESSION_ID";
/// Env the rendered launch data lists for removal, since each can undo a narrowed grant (the
/// sandbox ones steer mounts and filesystem mode). Applied once a guarded spawn uses it (#1405).
const SCRUBBED_ENV: [&str; 5] = [
    "CHELA_TRUSTED_PATHS",
    "CHELA_POLICY_OVERRIDE",
    "CHELA_SANDBOX_ALLOWED_MOUNTS",
    "CHELA_SANDBOX_FILESYSTEM_MODE",
    "CHELA_SANDBOX_INNER_NAMES",
];

/// Every flag [`Granted::render`] can emit: its own seven, plus the `SandboxGh::flags()` and
/// `SandboxTmux::flags()` outputs (`--no-gh`, `--gh-token-file`, `--allow-tmux`, config.rs) that
/// arrive as the opaque `gh_flags` / `tmux_flags`. A pre-loaded one is refused by `spawn_with`.
const CAPABILITY_FLAGS: [&str; 10] = [
    "--tools",
    "--trusted-path",
    "--sandbox",
    "--policy",
    "--profile",
    "--auth",
    "--approval-parent-tools",
    "--no-gh",
    "--gh-token-file",
    "--allow-tmux",
];

/// `agent` or `msg_send` under any spelling (case, `-` for `_`): never held by a child.
fn reserved_tool(name: &str) -> Option<&'static str> {
    let key = name.to_ascii_lowercase().replace('-', "_");
    [AGENT_TOOL, MAILBOX_TOOL].into_iter().find(|t| *t == key)
}

/// One `--tools` list token as the child CLI splits it: non-empty, no `,`, no whitespace.
fn tool_token_ok(name: &str) -> bool {
    !name.is_empty() && !name.contains(',') && !name.contains(char::is_whitespace)
}

/// Policy strictness: `Headless < AllowAll` (lower is stricter).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PolicyLevel {
    Headless,
    AllowAll,
}

impl PolicyLevel {
    fn flag(self) -> &'static str {
        ["headless", "allow-all"][usize::from(self == Self::AllowAll)]
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "headless" => Some(Self::Headless),
            "allow-all" => Some(Self::AllowAll),
            _ => None,
        }
    }
}

/// Everything the parent holds that a child could inherit. `gh_flags` / `tmux_flags` are the
/// opaque `SandboxGh::flags()` / `SandboxTmux::flags()` output: equality only.
#[derive(Clone, Debug)]
pub struct Capabilities {
    pub tools: BTreeSet<String>,
    pub policy: PolicyLevel,
    /// `false` with `AllowAll` renders no `--policy` flag (an auto-detected allow-all, #750).
    pub policy_explicit: bool,
    pub profile: Option<String>,
    /// The parent's roots as it resolved them once at startup (`ConfinementContext`); `admit`
    /// never resolves them again.
    pub trusted_paths: Vec<PathBuf>,
    pub sandbox: Option<String>,
    pub gh_flags: Vec<String>,
    pub tmux_flags: Vec<String>,
    /// The parent's approval set, rendered iff `attended` (#1202).
    pub approval_tools: BTreeSet<String>,
    pub attended: bool,
    pub subscription_auth: bool,
    /// The parent's own session, the only source of the child's mailbox channel.
    pub session_id: Option<String>,
}

/// The narrowing a caller asks for. `None` means "inherit the parent's value". The field set is
/// closed: `attended`, approval, auth, gh/tmux flags and the mailbox come from the parent only.
#[derive(Clone, Debug, Default)]
pub struct Request {
    pub tools: Option<Vec<String>>,
    pub policy: Option<String>,
    pub profile: Option<String>,
    pub trusted_paths: Option<Vec<String>>,
    pub sandbox: Option<String>,
}

const REQUEST_FIELDS: [&str; 5] = ["tools", "policy", "profile", "trusted_paths", "sandbox"];

impl Request {
    /// Parse the `caps` object of a spec. Absent (`null`) is `Request::default()` (inherit, C13);
    /// any key outside the closed field set is `Unmodeled(key)` (C12, C29).
    pub fn from_json(value: &serde_json::Value) -> Result<Self, CeilingViolation> {
        let Some(map) = value.as_object() else {
            return if value.is_null() {
                Ok(Self::default())
            } else {
                Err(CeilingViolation::Malformed("caps".into()))
            };
        };
        if let Some(key) = map.keys().find(|k| !REQUEST_FIELDS.contains(&k.as_str())) {
            return Err(CeilingViolation::Unmodeled(key.clone()));
        }
        let bad = |k: &str| CeilingViolation::Malformed(k.into());
        let strings = |k: &str| -> Result<Option<Vec<String>>, CeilingViolation> {
            map.get(k)
                .filter(|v| !v.is_null())
                .map(|v| serde_json::from_value(v.clone()).map_err(|_| bad(k)))
                .transpose()
        };
        let text = |k: &str| -> Result<Option<String>, CeilingViolation> {
            map.get(k)
                .filter(|v| !v.is_null())
                .map(|v| v.as_str().map(str::to_owned).ok_or_else(|| bad(k)))
                .transpose()
        };
        Ok(Self {
            tools: strings("tools")?,
            policy: text("policy")?,
            profile: text("profile")?,
            trusted_paths: strings("trusted_paths")?,
            sandbox: text("sandbox")?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CeilingViolation {
    Tools {
        extra: Vec<String>,
    },
    NestedAgent,
    Policy,
    Profile,
    Path {
        path: String,
        why: PathWhy,
    },
    Sandbox,
    /// A trusted root the parent holds cannot bound anything (chela#1414).
    HeldRoot {
        why: HeldRootWhy,
    },
    /// A key the closed field set does not contain.
    Unmodeled(String),
    /// A modelled field with a value of the wrong type, or a string that does not parse.
    Malformed(String),
}

/// Why a held parent root was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeldRootWhy {
    Empty,
    Relative,
    NotUtf8,
}

/// Why a trusted path was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathWhy {
    /// Resolves, but not to or under a parent root.
    Outside,
    /// Does not resolve (missing, permission, ...); the io kind is kept.
    Unresolvable(std::io::ErrorKind),
    /// The resolved path cannot be rendered as UTF-8 argv.
    NotUtf8,
}

impl std::fmt::Display for PathWhy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Outside => f.write_str("not under a parent root"),
            Self::Unresolvable(kind) => write!(f, "does not resolve: {kind}"),
            Self::NotUtf8 => f.write_str("not UTF-8"),
        }
    }
}

/// Requested strings are printed with `{:?}` escaping, never raw (a newline or escape sequence
/// in a request cannot forge log or terminal text).
impl std::fmt::Display for CeilingViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tools { extra } => write!(f, "tools exceed the parent's: {extra:?}"),
            Self::NestedAgent => f.write_str("a child may not hold the agent tool"),
            Self::Policy => f.write_str("policy is more permissive than the parent's"),
            Self::Profile => f.write_str("profile must equal the parent's"),
            Self::Path { path, why } => write!(f, "trusted path refused ({why}): {path:?}"),
            Self::Sandbox => f.write_str("sandbox must equal the parent's"),
            Self::HeldRoot { why } => write!(f, "a parent trusted root is unusable: {why:?}"),
            Self::Unmodeled(field) => write!(f, "field not modelled by the ceiling: {field:?}"),
            Self::Malformed(field) => write!(f, "field is malformed: {field:?}"),
        }
    }
}

impl std::error::Error for CeilingViolation {}

/// The parent's ceiling. `normalize` maps tool aliases (`Bash`, `Read`) to chela names; the
/// kernel cannot depend on chela-tools, so the caller injects it.
#[derive(Clone, Debug)]
pub struct Ceiling {
    parent: Capabilities,
    normalize: fn(&str) -> String,
}

impl Ceiling {
    /// The parent's tools are normalised like requested ones; a name that is not one CLI token,
    /// or is `agent` / `msg_send` under any spelling, is dropped, so neither inherit nor
    /// narrowing can carry it (chela#1414).
    #[must_use]
    pub fn new(mut parent: Capabilities, normalize: fn(&str) -> String) -> Self {
        parent.tools = (parent.tools.iter())
            .map(|t| normalize(t))
            .filter(|t| tool_token_ok(t) && reserved_tool(t).is_none())
            .collect();
        Self { parent, normalize }
    }

    /// Mint a [`Granted`] iff `req ⊑ ceiling`; fail closed otherwise.
    pub fn admit(&self, req: &Request) -> Result<Granted, CeilingViolation> {
        let p = &self.parent;
        let malformed = |k: &str| CeilingViolation::Malformed(k.into());
        let tools: BTreeSet<String> = match &req.tools {
            None => p.tools.clone(),
            Some(list) => {
                let want: BTreeSet<String> = list.iter().map(|t| (self.normalize)(t)).collect();
                if !want.iter().all(|t| tool_token_ok(t)) {
                    return Err(malformed("tools"));
                }
                match want.iter().find_map(|t| reserved_tool(t)) {
                    Some(AGENT_TOOL) => return Err(CeilingViolation::NestedAgent),
                    Some(t) => return Err(CeilingViolation::Unmodeled(t.into())),
                    None => {}
                }
                let extra: Vec<String> = want.difference(&p.tools).cloned().collect();
                if !extra.is_empty() {
                    return Err(CeilingViolation::Tools { extra });
                }
                want
            }
        };

        // A string that does not parse is `Malformed`; one that parses but exceeds the parent
        // keeps its field's own cause. Held profile and sandbox values are parsed too, so an
        // invalid one is never copied into a grant.
        let (policy, policy_explicit) = match req.policy.as_deref() {
            None => (p.policy, p.policy_explicit),
            Some(s) => match PolicyLevel::parse(s).ok_or_else(|| malformed("policy"))? {
                level if level <= p.policy => (level, level != p.policy || p.policy_explicit),
                _ => return Err(CeilingViolation::Policy),
            },
        };

        // The child CLI's own `--profile` parser.
        let profile_ok = |s: &String| chela_policy::profile_tiers(s).is_some();
        let held_and_asked = [&p.profile, &req.profile];
        if !held_and_asked.into_iter().flatten().all(profile_ok) {
            return Err(malformed("profile"));
        }
        let profile = match &req.profile {
            None => p.profile.clone(),
            Some(s) if p.profile.as_deref() == Some(s) => Some(s.clone()),
            Some(_) => return Err(CeilingViolation::Profile),
        };

        // Every held root is checked before either branch reads one (I1): an empty or relative
        // root bounds nothing, so no request is admitted while the parent holds one.
        let held: Vec<&str> = (p.trusted_paths.iter())
            .map(|r| held_root_ok(r))
            .collect::<Result<_, _>>()?;
        let trusted_paths = match &req.trusted_paths {
            None => held.into_iter().map(str::to_owned).collect(),
            Some(list) => self.narrow_paths(list)?,
        };

        for s in [&p.sandbox, &req.sandbox].into_iter().flatten() {
            s.parse::<crate::config::SandboxPreset>()
                .map_err(|_| malformed("sandbox"))?;
        }
        let sandbox = match (&p.sandbox, &req.sandbox) {
            (parent, None) => parent.clone(),
            (Some(parent), Some(s)) if parent == s => Some(s.clone()),
            _ => return Err(CeilingViolation::Sandbox),
        };

        Ok(Granted {
            tools,
            policy,
            policy_explicit,
            profile,
            trusted_paths,
            sandbox,
            gh_flags: p.gh_flags.clone(),
            tmux_flags: p.tmux_flags.clone(),
            approval_tools: p.approval_tools.clone(),
            attended: p.attended,
            subscription_auth: p.subscription_auth,
            mailbox: (p.session_id.clone())
                .filter(|s| !s.is_empty())
                .map(|parent_session_id| ParentChannel { parent_session_id }),
        })
    }

    /// Every requested path, canonicalised, must sit under a parent root held as is; the canonical
    /// form is rendered (a `..` or symlink cannot widen it, C8, C9). `admit` has already refused
    /// any held root `held_root_ok` rejects.
    fn narrow_paths(&self, list: &[String]) -> Result<Vec<String>, CeilingViolation> {
        list.iter()
            .map(|raw| {
                let refuse = |why| CeilingViolation::Path {
                    path: raw.clone(),
                    why,
                };
                let canon = std::fs::canonicalize(raw)
                    .map_err(|e| refuse(PathWhy::Unresolvable(e.kind())))?;
                self.parent
                    .trusted_paths
                    .iter()
                    .any(|r| canon.starts_with(r))
                    .then_some(())
                    .ok_or_else(|| refuse(PathWhy::Outside))?;
                utf8(&canon, raw)
            })
            .collect()
    }
}

/// A held root must be non-empty, absolute and UTF-8 to bound a request (chela#1414 I1).
fn held_root_ok(root: &Path) -> Result<&str, CeilingViolation> {
    let refuse = |why| CeilingViolation::HeldRoot { why };
    if root.as_os_str().is_empty() {
        return Err(refuse(HeldRootWhy::Empty));
    }
    if !root.is_absolute() {
        return Err(refuse(HeldRootWhy::Relative));
    }
    root.to_str().ok_or_else(|| refuse(HeldRootWhy::NotUtf8))
}

fn utf8(p: &Path, shown: &str) -> Result<String, CeilingViolation> {
    p.to_str()
        .map(str::to_owned)
        .ok_or_else(|| CeilingViolation::Path {
            path: shown.to_owned(),
            why: PathWhy::NotUtf8,
        })
}

/// The channel a child uses to message its parent. Set by `admit` only from the parent's own
/// session id; not requestable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParentChannel {
    pub parent_session_id: String,
}

/// A sealed grant: private fields, no `Default`, not `Clone`. Only [`Ceiling::admit`] makes one.
///
/// ```compile_fail
/// use std::collections::BTreeSet;
/// let _ = chela_kernel::capability::Granted {
///     tools: BTreeSet::new(),
///     policy: chela_kernel::capability::PolicyLevel::Headless,
///     policy_explicit: false,
///     profile: None,
///     trusted_paths: vec![],
///     sandbox: None,
///     gh_flags: vec![],
///     tmux_flags: vec![],
///     approval_tools: BTreeSet::new(),
///     attended: false,
///     subscription_auth: false,
///     mailbox: None,
/// };
/// ```
/// ```compile_fail
/// fn dup(g: chela_kernel::capability::Granted) { let _ = g.clone(); }
/// ```
/// ```compile_fail
/// let _ = <chela_kernel::capability::Granted as Default>::default();
/// ```
/// ```compile_fail
/// fn twice(g: chela_kernel::capability::Granted) {
///     let a = g.render();
///     let b = g.render();
/// }
/// ```
/// Positive twin: a grant renders once.
/// ```
/// fn once(g: chela_kernel::capability::Granted) { let _ = g.render(); }
/// ```
#[derive(Debug)]
pub struct Granted {
    tools: BTreeSet<String>,
    policy: PolicyLevel,
    policy_explicit: bool,
    profile: Option<String>,
    trusted_paths: Vec<String>,
    sandbox: Option<String>,
    gh_flags: Vec<String>,
    tmux_flags: Vec<String>,
    approval_tools: BTreeSet<String>,
    attended: bool,
    subscription_auth: bool,
    mailbox: Option<ParentChannel>,
}

impl Granted {
    #[must_use]
    pub fn tools(&self) -> &BTreeSet<String> {
        &self.tools
    }

    #[must_use]
    pub fn mailbox(&self) -> Option<&ParentChannel> {
        self.mailbox.as_ref()
    }

    /// Keep only the granted tools also in `keep` (a definition's list): shrink only, a name not
    /// already granted is ignored. Consumes `self`, so narrowing never duplicates a grant.
    #[must_use]
    pub fn narrow_tools(mut self, keep: &BTreeSet<String>) -> Self {
        self.tools.retain(|t| keep.contains(t));
        self
    }

    /// The only producer of [`PreparedSpawn`] data (`--tools`, capability tail, mailbox env); the
    /// live launcher does not consume it yet (chela#1405). Order is the legacy one
    /// (`agent_child_args` + `child_passthrough`), so argv stays byte-identical.
    #[must_use]
    pub fn render(self) -> PreparedSpawn {
        let mut tools = self.tools;
        if self.mailbox.is_some() {
            tools.insert(MAILBOX_TOOL.into());
        }
        let mut argv = vec![
            "--tools".to_owned(),
            tools.into_iter().collect::<Vec<_>>().join(","),
        ];
        for path in &self.trusted_paths {
            argv.extend(["--trusted-path".to_owned(), path.clone()]);
        }
        if let Some(preset) = &self.sandbox {
            argv.extend(["--sandbox".to_owned(), preset.clone()]);
        }
        argv.extend(self.gh_flags);
        argv.extend(self.tmux_flags);
        if self.policy_explicit || self.policy != PolicyLevel::AllowAll {
            argv.extend(["--policy".to_owned(), self.policy.flag().to_owned()]);
        }
        if let Some(profile) = self.profile {
            argv.extend(["--profile".to_owned(), profile]);
        }
        if self.subscription_auth {
            argv.extend(["--auth".to_owned(), "subscription".to_owned()]);
        }
        if self.attended {
            let set = self
                .approval_tools
                .into_iter()
                .collect::<Vec<_>>()
                .join(",");
            argv.extend(["--approval-parent-tools".to_owned(), set]);
        }
        let (env_set, mut env_remove) = match self.mailbox {
            Some(c) => (
                vec![(PARENT_SESSION_ENV.to_owned(), c.parent_session_id)],
                vec![],
            ),
            None => (vec![], vec![PARENT_SESSION_ENV.to_owned()]),
        };
        env_remove.extend(SCRUBBED_ENV.iter().map(|k| (*k).to_owned()));
        PreparedSpawn {
            argv,
            env_set,
            env_remove,
        }
    }
}

/// A rendered child launch: argv and env data, spawned at most once by [`Self::spawn_with`]. Not
/// `Clone`; fields private; nothing outside this module can construct one except through
/// [`Granted::render`].
///
/// ```compile_fail
/// fn clone_it(p: chela_kernel::capability::PreparedSpawn) { let _ = p.clone(); }
/// ```
/// ```compile_fail
/// use std::process::Command;
/// fn spawn_twice(p: chela_kernel::capability::PreparedSpawn) {
///     let _ = p.spawn_with(Command::new("true"), |c| c.spawn());
///     let _ = p.spawn_with(Command::new("true"), |c| c.spawn());
/// }
/// ```
/// Positive twin: a launch spawns once.
/// ```
/// use std::process::Command;
/// fn spawn_once(p: chela_kernel::capability::PreparedSpawn) {
///     let _ = p.spawn_with(Command::new("true"), |c| c.spawn());
/// }
/// ```
#[derive(Debug)]
pub struct PreparedSpawn {
    argv: Vec<String>,
    env_set: Vec<(String, String)>,
    env_remove: Vec<String>,
}

impl PreparedSpawn {
    #[must_use]
    pub fn argv(&self) -> &[String] {
        &self.argv
    }

    #[must_use]
    pub fn env_set(&self) -> &[(String, String)] {
        &self.env_set
    }

    #[must_use]
    pub fn env_remove(&self) -> &[String] {
        &self.env_remove
    }

    /// Apply exactly the rendered argv and env to `cmd`, then call `spawn` once (it may retry
    /// inside, e.g. on ETXTBSY; its final result is returned). The caller sets only program args
    /// and stdio. Refused before `spawn` runs, so nothing starts: a pre-loaded capability flag
    /// (`--f`, `--f=v`, `--no-gh*`, or any flag this launch renders), any non-UTF-8 argument, or
    /// a set or removal of a scrubbed or mailbox env key on `cmd`.
    pub fn spawn_with(
        self,
        mut cmd: Command,
        mut spawn: impl FnMut(&mut Command) -> std::io::Result<Child>,
    ) -> Result<Child, SpawnError> {
        let rendered = self.argv.iter().filter(|a| a.starts_with("--"));
        let flags: BTreeSet<&str> = CAPABILITY_FLAGS
            .into_iter()
            .chain(rendered.map(String::as_str))
            .collect();
        for arg in cmd.get_args() {
            let arg = arg.to_str().ok_or(SpawnError::NotUtf8Arg)?;
            let name = arg.split_once('=').map_or(arg, |(name, _)| name);
            if flags.contains(name) || name.starts_with("--no-gh") {
                return Err(SpawnError::PreloadedFlag(name.to_owned()));
            }
        }
        let guarded = || std::iter::once(PARENT_SESSION_ENV).chain(SCRUBBED_ENV);
        for (key, _) in cmd.get_envs() {
            let key = key.to_string_lossy();
            if guarded().any(|g| g.eq_ignore_ascii_case(&key)) {
                return Err(SpawnError::PreloadedEnv(key.into_owned()));
            }
        }
        cmd.args(&self.argv);
        for (key, value) in &self.env_set {
            cmd.env(key, value);
        }
        for key in &self.env_remove {
            cmd.env_remove(key);
        }
        spawn(&mut cmd).map_err(SpawnError::Io)
    }
}

/// Why [`PreparedSpawn::spawn_with`] started no child.
#[derive(Debug)]
pub enum SpawnError {
    /// The command already carried this capability flag.
    PreloadedFlag(String),
    /// An argument was not UTF-8, so it could not be checked.
    NotUtf8Arg,
    /// The command already set or removed this capability env key.
    PreloadedEnv(String),
    /// The spawn closure's final error.
    Io(std::io::Error),
}

impl std::fmt::Display for SpawnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PreloadedFlag(k) => write!(f, "capability flag pre-set on command: {k:?}"),
            Self::NotUtf8Arg => f.write_str("non-UTF-8 argument on command"),
            Self::PreloadedEnv(k) => write!(f, "capability env pre-set on command: {k:?}"),
            Self::Io(e) => write!(f, "spawn failed: {e}"),
        }
    }
}

impl std::error::Error for SpawnError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn norm(s: &str) -> String {
        match s {
            "Bash" => "bash",
            "read-file" => "read_file",
            o => o,
        }
        .to_owned()
    }

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    fn parent() -> Capabilities {
        Capabilities {
            tools: set(&["agent", "bash", "read_file"]),
            policy: PolicyLevel::AllowAll,
            policy_explicit: true,
            profile: None,
            trusted_paths: vec![],
            sandbox: None,
            gh_flags: vec![],
            tmux_flags: vec![],
            approval_tools: set(&["bash"]),
            attended: false,
            subscription_auth: false,
            session_id: None,
        }
    }

    fn admit(p: Capabilities, req: &Request) -> Result<Granted, CeilingViolation> {
        Ceiling::new(p, norm).admit(req)
    }

    fn argv(p: Capabilities, req: &Request) -> Vec<String> {
        admit(p, req).expect("admitted").render().argv().to_vec()
    }

    fn req(v: serde_json::Value) -> Request {
        Request::from_json(&v).expect("request")
    }

    fn strs(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn admit_c1_fork_inherits_parent_tools_minus_agent() {
        let g = admit(parent(), &Request::default()).unwrap();
        assert_eq!(g.tools(), &set(&["bash", "read_file"]));
        // chela#1414: the parent's set is normalised, and `agent` / `msg_send` go under any
        // spelling, on inherit and when a request names the spelling the parent holds.
        let mut p = parent();
        p.tools = set(&["Agent", "MSG_SEND", "msg-send", "Bash", "read_file"]);
        let g = admit(p.clone(), &Request::default()).unwrap();
        assert_eq!(g.tools(), &set(&["bash", "read_file"]));
        let r = req(json!({"tools": ["Agent"]}));
        assert_eq!(
            admit(p.clone(), &r).unwrap_err(),
            CeilingViolation::NestedAgent
        );
        let r = req(json!({"tools": ["MSG_SEND"]}));
        let want = CeilingViolation::Unmodeled("msg_send".into());
        assert_eq!(admit(p, &r).unwrap_err(), want);
    }

    #[test]
    fn admit_c2_c3_c4_tools() {
        let widen = req(json!({"tools": ["bash", "write_file"]}));
        assert_eq!(
            admit(parent(), &widen).unwrap_err(),
            CeilingViolation::Tools {
                extra: strs(&["write_file"])
            }
        );
        let nested = req(json!({"tools": ["agent"]}));
        assert_eq!(
            admit(parent(), &nested).unwrap_err(),
            CeilingViolation::NestedAgent
        );
        let empty = req(json!({"tools": []}));
        assert_eq!(argv(parent(), &empty)[..2], strs(&["--tools", ""]));
    }

    #[test]
    fn admit_c5_c6_policy_order() {
        let mut headless = parent();
        headless.policy = PolicyLevel::Headless;
        let up = req(json!({"policy": "allow-all"}));
        assert_eq!(admit(headless, &up).unwrap_err(), CeilingViolation::Policy);
        let mut auto = parent();
        auto.policy_explicit = false;
        assert!(!argv(auto.clone(), &Request::default()).contains(&"--policy".to_owned()));
        let down = req(json!({"policy": "headless"}));
        let a = argv(auto, &down);
        assert!(a.windows(2).any(|w| w == ["--policy", "headless"]));
    }

    #[test]
    fn admit_c7_c16_profile_is_equal_or_refused() {
        let mut p = parent();
        p.profile = Some("review".into());
        assert!(argv(p.clone(), &Request::default())
            .windows(2)
            .any(|w| w == ["--profile", "review"]));
        let r = req(json!({"profile": "plan"}));
        assert_eq!(admit(p.clone(), &r).unwrap_err(), CeilingViolation::Profile);
        let r = req(json!({"profile": "review --policy allow-all"}));
        let want = CeilingViolation::Malformed("profile".into());
        assert_eq!(admit(p.clone(), &r).unwrap_err(), want);
        assert_eq!(
            admit(parent(), &req(json!({"profile": "plan"}))).unwrap_err(),
            CeilingViolation::Profile
        );
    }

    #[test]
    fn admit_c8_c9_trusted_paths_are_canonicalised_under_parent() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let root = base.join("root");
        let outside = base.join("outside");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        let mut p = parent();
        p.trusted_paths = vec![root.clone()];
        let ok = req(json!({"trusted_paths": [root.join("sub")]}));
        assert!(argv(p.clone(), &ok).contains(
            &root
                .join("sub")
                .canonicalize()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        ));
        for bad in [
            root.join("sub/../../outside"),
            root.join("link"),
            root.join("missing"),
        ] {
            let r = req(json!({"trusted_paths": [bad]}));
            assert!(
                matches!(admit(p.clone(), &r), Err(CeilingViolation::Path { .. })),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn admit_c10_sandbox_inherits_never_drops() {
        let mut p = parent();
        p.sandbox = Some("read-only".into());
        assert!(argv(p.clone(), &Request::default())
            .windows(2)
            .any(|w| w == ["--sandbox", "read-only"]));
        let wide = req(json!({"sandbox": "danger-full-access"}));
        assert_eq!(admit(p, &wide).unwrap_err(), CeilingViolation::Sandbox);
        assert_eq!(
            admit(parent(), &req(json!({"sandbox": "bogus"}))).unwrap_err(),
            CeilingViolation::Malformed("sandbox".into())
        );
    }

    #[test]
    fn sandbox_none_parent_refuses_any_preset() {
        for preset in ["read-only", "workspace-write", "danger-full-access"] {
            assert_eq!(
                admit(parent(), &req(json!({"sandbox": preset}))).unwrap_err(),
                CeilingViolation::Sandbox,
                "{preset}"
            );
        }
        assert!(admit(parent(), &Request::default()).is_ok());
    }

    #[test]
    fn sandbox_equal_ok() {
        let mut p = parent();
        p.sandbox = Some("read-only".into());
        assert!(admit(p, &req(json!({"sandbox": "read-only"}))).is_ok());
    }

    #[test]
    fn sandbox_different_preset_refused() {
        let mut p = parent();
        p.sandbox = Some("workspace-write".into());
        for other in ["read-only", "danger-full-access"] {
            assert_eq!(
                admit(p.clone(), &req(json!({"sandbox": other}))).unwrap_err(),
                CeilingViolation::Sandbox
            );
        }
    }

    #[test]
    fn render_scrubs_every_env_that_can_undo_a_grant() {
        // chela#1405: the sandbox control vars join the overrides. CHELA_HOME stays (a scrub
        // would move where the child keeps its state, out of scope here).
        let required = [
            "CHELA_TRUSTED_PATHS",
            "CHELA_POLICY_OVERRIDE",
            "CHELA_SANDBOX_ALLOWED_MOUNTS",
            "CHELA_SANDBOX_FILESYSTEM_MODE",
            "CHELA_SANDBOX_INNER_NAMES",
        ];
        assert_eq!(&SCRUBBED_ENV[..], &required[..]);
        for session in [None, Some("Y".to_owned())] {
            let mut p = parent();
            p.session_id = session;
            let r = admit(p, &Request::default()).unwrap().render();
            for name in required {
                assert!(r.env_remove().contains(&name.to_owned()), "{name}");
            }
            assert!(!r.env_remove().contains(&"CHELA_HOME".to_owned()));
        }
    }

    #[test]
    fn admit_c11_attended_child_carries_the_approval_set() {
        let mut p = parent();
        p.attended = true;
        let a = argv(p, &req(json!({"tools": ["bash"]})));
        assert_eq!(a[a.len() - 2..], strs(&["--approval-parent-tools", "bash"]));
    }

    #[test]
    fn admit_c12_c13_c29_unmodelled_fields_fail_closed() {
        for key in ["env", "attended", "mailbox", "channel"] {
            let v = json!({ key: 1 });
            assert_eq!(
                Request::from_json(&v).unwrap_err(),
                CeilingViolation::Unmodeled(key.into())
            );
        }
        let msg = req(json!({"tools": ["msg_send"]}));
        assert_eq!(
            admit(parent(), &msg).unwrap_err(),
            CeilingViolation::Unmodeled("msg_send".into())
        );
        let inherit = admit(
            parent(),
            &Request::from_json(&serde_json::Value::Null).unwrap(),
        )
        .unwrap();
        assert_eq!(inherit.tools(), &set(&["bash", "read_file"]));
    }

    #[test]
    fn admit_c14_tool_aliases_are_normalised_before_the_subset_check() {
        let g = admit(parent(), &req(json!({"tools": ["Bash", "read-file"]}))).unwrap();
        assert_eq!(g.tools(), &set(&["bash", "read_file"]));
        assert!(matches!(
            admit(parent(), &req(json!({"tools": ["Nope"]}))),
            Err(CeilingViolation::Tools { .. })
        ));
    }

    #[test]
    fn admit_c8c_parent_roots_are_held_not_resolved_again() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        std::fs::create_dir_all(base.join("a/sub")).unwrap();
        // A held root that is a symlink to `/` (retargeted after the parent started) or a
        // relative path grants nothing: the ceiling never resolves a parent root again.
        let link = base.join("data");
        std::os::unix::fs::symlink("/", &link).unwrap();
        let mut p = parent();
        p.trusted_paths = vec![link.clone()];
        for want in [base.join("a/sub"), PathBuf::from("/tmp")] {
            let r = req(json!({"trusted_paths": [want]}));
            let got = admit(p.clone(), &r).unwrap_err();
            assert!(matches!(
                got,
                CeilingViolation::Path {
                    why: PathWhy::Outside,
                    ..
                }
            ));
        }
        // chela#1414: an empty or relative held root admits nothing, in either branch, even
        // beside a usable root.
        let rows = [("", HeldRootWhy::Empty), ("a", HeldRootWhy::Relative)];
        for (root, why) in rows {
            let mut p = parent();
            p.trusted_paths = vec![base.clone(), PathBuf::from(root)];
            let narrow = req(json!({"trusted_paths": [base.join("a/sub")]}));
            for r in [
                Request::default(),
                narrow,
                req(json!({"trusted_paths": []})),
            ] {
                let got = admit(p.clone(), &r).unwrap_err();
                assert_eq!(got, CeilingViolation::HeldRoot { why }, "{root:?}");
            }
        }
        let mut p = parent();
        p.trusted_paths = vec![link.clone()];
        assert!(argv(p, &Request::default()).contains(&link.to_str().unwrap().to_owned()));
    }

    #[test]
    fn errors_name_their_cause() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        std::fs::create_dir_all(base.join("root")).unwrap();
        let mut p = parent();
        p.trusted_paths = vec![base.join("root")];
        let r = req(json!({"trusted_paths": [base.join("root/nope")]}));
        let kind = std::io::ErrorKind::NotFound;
        assert!(matches!(
            admit(p, &r),
            Err(CeilingViolation::Path { why: PathWhy::Unresolvable(k), .. }) if k == kind
        ));
        for (v, key) in [
            (json!({"tools": "bash"}), "tools"),
            (json!({"policy": 3}), "policy"),
            (json!("caps"), "caps"),
            (json!([1]), "caps"),
            (json!(7), "caps"),
        ] {
            let want = CeilingViolation::Malformed(key.into());
            assert_eq!(Request::from_json(&v).unwrap_err(), want);
        }
        // chela#1414 2b: a string that does not parse is `Malformed`, not the field's cause.
        for (v, key) in [
            (json!({"policy": "root"}), "policy"),
            (json!({"profile": "Bad Name"}), "profile"),
            (json!({"profile": ""}), "profile"),
            (json!({"sandbox": "bogus"}), "sandbox"),
        ] {
            let want = CeilingViolation::Malformed(key.into());
            assert_eq!(admit(parent(), &req(v)).unwrap_err(), want);
        }
        // chela#1414 2a: a held root is refused as `HeldRoot`, never as the request's `Path`.
        use std::os::unix::ffi::OsStrExt;
        let not_utf8 = PathBuf::from(std::ffi::OsStr::from_bytes(b"/tmp/\xff"));
        let rows = [
            (PathBuf::new(), HeldRootWhy::Empty),
            (PathBuf::from("rel"), HeldRootWhy::Relative),
            (not_utf8, HeldRootWhy::NotUtf8),
        ];
        for (root, why) in rows {
            let mut p = parent();
            p.trusted_paths = vec![root];
            let got = admit(p, &Request::default()).unwrap_err();
            assert_eq!(got, CeilingViolation::HeldRoot { why });
        }
        // Item 5: the cause is named in words and a requested path is printed escaped.
        let v = CeilingViolation::Path {
            path: "a\nb\x1b[2J".into(),
            why: PathWhy::Outside,
        };
        let text = v.to_string();
        assert!(text.contains("not under a parent root"), "{text}");
        assert!(!text.contains('\n') && !text.contains('\x1b'), "{text}");
        let text = CeilingViolation::Unmodeled("k\ny".into()).to_string();
        assert!(!text.contains('\n'), "{text}");
    }

    /// SUPERSET-style randomised check of I1 (chela#1414): parents hold random roots (empty,
    /// relative, `.`, `..`, absolute, non-UTF-8); no request is admitted while one is unusable,
    /// and every admitted path is absolute and under a held root. Seeds are fixed and printed.
    #[test]
    fn admit_never_trusts_an_unusable_held_root_randomised() {
        use std::os::unix::ffi::OsStrExt;
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        std::fs::create_dir_all(base.join("a/sub")).unwrap();
        let roots = [
            PathBuf::new(),
            PathBuf::from("a"),
            PathBuf::from("."),
            PathBuf::from(".."),
            base.clone(),
            base.join("a"),
            PathBuf::from(std::ffi::OsStr::from_bytes(b"/tmp/\xff")),
        ];
        let paths = [
            base.join("a/sub"),
            base.clone(),
            PathBuf::from("/"),
            PathBuf::from("."),
            PathBuf::from("a"),
            PathBuf::from("/tmp"),
        ];
        for seed in [1_u64, 7, 42, 1414, 0x00C0_FFEE] {
            let mut x = seed;
            let mut next = |n: usize| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                usize::try_from(x % n as u64).unwrap()
            };
            for _ in 0..200 {
                let mut p = parent();
                p.trusted_paths = (0..1 + next(3))
                    .map(|_| roots[next(roots.len())].clone())
                    .collect();
                let r = match next(3) {
                    0 => Request::default(),
                    n => Request {
                        trusted_paths: Some(
                            (0..n)
                                .map(|_| paths[next(paths.len())].to_string_lossy().into())
                                .collect(),
                        ),
                        ..Request::default()
                    },
                };
                let bad = p
                    .trusted_paths
                    .iter()
                    .any(|h| h.to_str().is_none() || !h.is_absolute());
                let got = admit(p.clone(), &r);
                if bad {
                    let held = matches!(got, Err(CeilingViolation::HeldRoot { .. }));
                    assert!(held, "seed {seed}: {:?} {r:?} -> {got:?}", p.trusted_paths);
                } else if let Ok(g) = got {
                    for path in &g.trusted_paths {
                        let ok = Path::new(path).is_absolute()
                            && p.trusted_paths
                                .iter()
                                .any(|h| Path::new(path).starts_with(h));
                        assert!(ok, "seed {seed}: {path:?} under {:?}", p.trusted_paths);
                    }
                }
            }
        }
    }

    #[test]
    fn render_keeps_legacy_flag_order() {
        let mut p = parent();
        p.trusted_paths = vec!["/tmp".into()];
        p.sandbox = Some("read-only".into());
        p.gh_flags = strs(&["--allow-gh"]);
        p.tmux_flags = strs(&["--allow-tmux", "/s"]);
        p.profile = Some("plan".into());
        p.subscription_auth = true;
        p.attended = true;
        let a = argv(p, &Request::default());
        assert_eq!(
            a,
            strs(&[
                "--tools",
                "bash,read_file",
                "--trusted-path",
                "/tmp",
                "--sandbox",
                "read-only",
                "--allow-gh",
                "--allow-tmux",
                "/s",
                "--policy",
                "allow-all",
                "--profile",
                "plan",
                "--auth",
                "subscription",
                "--approval-parent-tools",
                "bash",
            ])
        );
    }

    #[test]
    fn render_c26_c27_c28_mailbox_comes_only_from_the_parent_session() {
        let none = admit(parent(), &Request::default()).unwrap().render();
        assert!(!none.argv()[1].contains("msg_send"));
        let scrub: Vec<String> = SCRUBBED_ENV.iter().map(|k| (*k).to_owned()).collect();
        let with_parent = [vec![PARENT_SESSION_ENV.to_owned()], scrub.clone()].concat();
        assert_eq!(none.env_remove(), with_parent);
        assert!(none.env_set().is_empty());
        // chela#1414: an empty session id is no channel.
        let mut p = parent();
        p.session_id = Some(String::new());
        let empty = admit(p, &req(json!({"tools": []}))).unwrap().render();
        assert_eq!(empty.argv()[..2], strs(&["--tools", ""]));
        assert!(empty.env_set().is_empty());
        assert_eq!(empty.env_remove(), with_parent);
        let mut p = parent();
        p.session_id = Some("Y".into());
        let with = admit(p.clone(), &req(json!({"tools": []})))
            .unwrap()
            .render();
        assert_eq!(with.argv()[..2], strs(&["--tools", "msg_send"]));
        assert_eq!(
            with.env_set(),
            [("CHELA_PARENT_SESSION_ID".to_owned(), "Y".to_owned())]
        );
        assert_eq!(with.env_remove(), scrub);
    }

    /// The `--tools` split the child CLI applies (crates/chela/src/main.rs, `--tools` arm).
    fn cli_tools(value: &str) -> BTreeSet<String> {
        value
            .split(',')
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect()
    }

    #[test]
    fn fix1_requested_tool_names_must_be_single_cli_tokens() {
        // chela#1414 I3: checked after normalising, before the reserved and subset checks.
        let mut p = parent();
        p.tools = set(&["bash", "x,agent", "bash ", " msg_send", ""]);
        for bad in ["x,agent", "bash ", " msg_send", "", "a b", "a\tb", "agent "] {
            let r = req(json!({"tools": [bad]}));
            let want = CeilingViolation::Malformed("tools".into());
            assert_eq!(admit(p.clone(), &r).unwrap_err(), want, "{bad:?}");
        }
    }

    #[test]
    fn fix1_held_tool_names_that_are_not_one_token_are_dropped() {
        let mut p = parent();
        p.tools = set(&["bash", "x,agent", "agent ", "\tmsg_send", "read file", ""]);
        let g = admit(p, &Request::default()).unwrap();
        assert_eq!(g.tools(), &set(&["bash"]));
    }

    #[test]
    fn fix1_rendered_tools_round_trip_through_the_child_cli_parser() {
        let held = ["bash", "read_file", "x,agent", " msg_send", "a b", "Agent"];
        for session in [None, Some("Y".to_owned())] {
            let mut p = parent();
            p.tools = set(&held);
            p.session_id = session.clone();
            for r in [Request::default(), req(json!({"tools": ["bash"]}))] {
                let g = admit(p.clone(), &r).unwrap();
                let mut want = g.tools().clone();
                if session.is_some() {
                    want.insert(MAILBOX_TOOL.into());
                }
                let seen = cli_tools(&g.render().argv()[1]);
                assert_eq!(seen, want, "{session:?} {r:?}");
            }
        }
    }

    #[test]
    fn fix1_profile_must_be_one_the_child_cli_accepts() {
        // Requested and held names go through chela_policy::profile_tiers, the CLI's parser.
        for name in ["readonly", "ro", "x"] {
            let mut p = parent();
            p.profile = Some(name.into());
            let want = CeilingViolation::Malformed("profile".into());
            let r = req(json!({ "profile": name }));
            assert_eq!(admit(p.clone(), &r).unwrap_err(), want, "{name}");
            assert_eq!(admit(p, &Request::default()).unwrap_err(), want, "{name}");
        }
        for name in ["plan", "review", "implement", "orchestrate"] {
            let mut p = parent();
            p.profile = Some(name.into());
            assert!(admit(p, &req(json!({ "profile": name }))).is_ok(), "{name}");
        }
    }

    #[test]
    fn fix1_held_sandbox_preset_is_parsed_before_inherit() {
        let mut p = parent();
        p.sandbox = Some("bogus".into());
        let want = CeilingViolation::Malformed("sandbox".into());
        assert_eq!(admit(p, &Request::default()).unwrap_err(), want);
    }

    #[test]
    fn fix1_malformed_sandbox_request_under_a_valid_held_preset() {
        let mut p = parent();
        p.sandbox = Some("read-only".into());
        let want = CeilingViolation::Malformed("sandbox".into());
        let r = req(json!({"sandbox": "nonsense"}));
        assert_eq!(admit(p, &r).unwrap_err(), want);
    }

    #[test]
    fn fix1_request_side_hyphenated_mailbox_is_refused() {
        let mut p = parent();
        p.tools = set(&["bash", "msg-send"]);
        let want = CeilingViolation::Unmodeled("msg_send".into());
        let r = req(json!({"tools": ["msg-send"]}));
        assert_eq!(admit(p, &r).unwrap_err(), want);
    }

    #[test]
    fn fix1_tools_display_escapes_requested_names() {
        let v = CeilingViolation::Tools {
            extra: vec!["a\nb\x1b[2J".into()],
        };
        let text = v.to_string();
        assert!(!text.contains('\n') && !text.contains('\x1b'), "{text}");
    }

    #[test]
    fn fix1_malformed_display_escapes_the_field() {
        let text = CeilingViolation::Malformed("k\ny\x1b[2J".into()).to_string();
        assert!(!text.contains('\n') && !text.contains('\x1b'), "{text}");
    }

    fn launch(session: Option<&str>, gh_flags: &[&str]) -> PreparedSpawn {
        let mut p = parent();
        p.session_id = session.map(str::to_owned);
        p.gh_flags = strs(gh_flags);
        admit(p, &Request::default()).unwrap().render()
    }

    /// Spawn through a guard expected to refuse: the closure must never run.
    fn refused(cmd: Command) -> SpawnError {
        let mut calls = 0;
        let err = launch(Some("Y"), &["--allow-gh"])
            .spawn_with(cmd, |_| {
                calls += 1;
                Err(std::io::Error::other("spawned"))
            })
            .unwrap_err();
        assert_eq!(calls, 0, "{err}");
        err
    }

    fn cmd(args: &[&str]) -> Command {
        let mut c = Command::new("chela");
        c.args(["-p", "x"]).args(args);
        c
    }

    #[test]
    fn preloaded_flag_refused() {
        let opaque = ["--allow-gh", "--no-gh", "--no-gh-anything"];
        for flag in CAPABILITY_FLAGS.into_iter().chain(opaque) {
            let eq = format!("{flag}=v");
            for args in [vec![flag], vec![flag, "v"], vec![eq.as_str()]] {
                let err = refused(cmd(&args));
                assert!(
                    matches!(&err, SpawnError::PreloadedFlag(f) if f == flag),
                    "{args:?}"
                );
            }
        }
        let err = launch(None, &[])
            .spawn_with(cmd(&["--model", "m", "--tool=x"]), |_| {
                Err(std::io::Error::other("reached"))
            })
            .unwrap_err();
        assert!(matches!(err, SpawnError::Io(_)), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_arg_refused() {
        use std::os::unix::ffi::OsStrExt;
        let mut c = cmd(&[]);
        c.arg(std::ffi::OsStr::from_bytes(b"--tools\xff"));
        assert!(matches!(refused(c), SpawnError::NotUtf8Arg));
    }

    fn guarded_env() -> Vec<&'static str> {
        [&[PARENT_SESSION_ENV][..], &SCRUBBED_ENV[..]].concat()
    }

    #[test]
    fn preloaded_env_set_refused() {
        for key in guarded_env() {
            for spelled in [key.to_owned(), key.to_ascii_lowercase()] {
                let mut c = cmd(&[]);
                c.env(&spelled, "/");
                let err = refused(c);
                assert!(
                    matches!(&err, SpawnError::PreloadedEnv(k) if *k == spelled),
                    "{err}"
                );
            }
        }
    }

    #[test]
    fn preloaded_env_remove_refused() {
        for key in guarded_env() {
            let mut c = cmd(&[]);
            c.env_remove(key);
            let err = refused(c);
            assert!(
                matches!(&err, SpawnError::PreloadedEnv(k) if k == key),
                "{err}"
            );
        }
    }

    #[test]
    fn rendered_args_and_env_applied_exactly() {
        // C28 at the spawn: the rendered session id wins, and with none the key is removed.
        for session in [Some("Y"), None] {
            let rendered = launch(session, &["--allow-gh"]);
            let want_args = [strs(&["-p", "x"]), rendered.argv().to_vec()].concat();
            let mut want_env: Vec<(String, Option<String>)> = (rendered.env_set().iter())
                .map(|(k, v)| (k.clone(), Some(v.clone())))
                .chain(rendered.env_remove().iter().map(|k| (k.clone(), None)))
                .chain([("CHELA_EVENT_LOG".to_owned(), Some("1".to_owned()))])
                .collect();
            want_env.sort();
            let mut c = cmd(&[]);
            c.env("CHELA_EVENT_LOG", "1");
            let mut seen = None;
            let err = rendered
                .spawn_with(c, |c| {
                    let args: Vec<String> =
                        c.get_args().map(|a| a.to_str().unwrap().into()).collect();
                    let mut env: Vec<(String, Option<String>)> = (c.get_envs())
                        .map(|(k, v)| {
                            (
                                k.to_str().unwrap().into(),
                                v.map(|v| v.to_str().unwrap().into()),
                            )
                        })
                        .collect();
                    env.sort();
                    seen = Some((args, env));
                    Err(std::io::Error::other("captured"))
                })
                .unwrap_err();
            assert!(matches!(err, SpawnError::Io(_)));
            assert_eq!(seen, Some((want_args, want_env)), "{session:?}");
        }
    }

    #[test]
    fn spawn_closure_error_propagates_no_charge_hook() {
        // C49 (spawn part): a program that does not exist returns the closure's error.
        let c = Command::new("/nonexistent/chela-p3a1b-c49");
        let err = launch(None, &[]).spawn_with(c, Command::spawn).unwrap_err();
        assert!(matches!(&err, SpawnError::Io(e) if e.kind() == std::io::ErrorKind::NotFound));
    }

    #[cfg(unix)]
    #[test]
    fn retry_closure_called_until_ok() {
        // The live ETXTBSY retry lives in the closure: entered once, its final Ok is returned.
        let (mut calls, mut tries) = (0, 0);
        let mut child = launch(None, &[])
            .spawn_with(Command::new("true"), |c| {
                calls += 1;
                loop {
                    tries += 1;
                    if tries < 3 {
                        continue; // a transient failure the closure retries
                    }
                    return c.spawn();
                }
            })
            .expect("spawned");
        assert!(child.wait().expect("wait").success());
        assert_eq!((calls, tries), (1, 3));
    }

    #[test]
    fn narrow_tools_only_shrinks() {
        let g = || admit(parent(), &Request::default()).unwrap();
        let keep = set(&["bash", "write_file", "agent", "msg_send"]);
        assert_eq!(g().narrow_tools(&keep).tools(), &set(&["bash"]));
        let all = set(&["bash", "read_file", "x"]);
        assert_eq!(g().narrow_tools(&all).tools(), &set(&["bash", "read_file"]));
        assert!(g().narrow_tools(&BTreeSet::new()).tools().is_empty());
        let r = g().narrow_tools(&keep).render();
        assert_eq!(r.argv()[..2], strs(&["--tools", "bash"]));
    }
}
