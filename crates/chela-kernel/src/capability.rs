//! Capability ceiling (chela#1388 P3-a1a, invariant I2).
//!
//! **I2 — a child never holds a capability its parent lacks, and this is decided once, in the
//! kernel, at dispatch.** A child's argv capability tail (`--tools`, `--policy`, `--profile`,
//! `--trusted-path`, `--sandbox`, the `--gh-*` / `--allow-tmux` flags, `--approval-parent-tools`)
//! is rendered only from a [`Granted`]. A `Granted` exists only if [`Ceiling::admit`] found the
//! request `⊑` the parent's [`Capabilities`]; a field the order does not model fails closed with
//! [`CeilingViolation::Unmodeled`].
//!
//! Trust boundary: the ceiling defends against adapter logic bugs and model- or ledger-supplied
//! requests, not against hostile Rust code in this workspace (same as `TaskGuard` and policy).
//! This slice has no budget: money is not an I2 capability here (P3-a2b adds the carve).
//!
//! Paths: a request is compared with the roots the parent already holds and parent roots are
//! never resolved again. P3-a1b must re-check a requested path before exec: the child resolves it
//! again at startup.

use std::collections::BTreeSet;
use std::path::PathBuf;

/// The nested-spawn tool: never granted to a child.
const AGENT_TOOL: &str = "agent";
/// The mailbox tool: granted only through [`Granted::mailbox`], never requested.
const MAILBOX_TOOL: &str = "msg_send";
const PARENT_SESSION_ENV: &str = "CHELA_PARENT_SESSION_ID";
/// Parent env a child must never inherit: each can undo a narrowed grant.
const SCRUBBED_ENV: [&str; 2] = ["CHELA_TRUSTED_PATHS", "CHELA_POLICY_OVERRIDE"];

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
                Err(CeilingViolation::Unmodeled("caps".into()))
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
    /// A key the closed field set does not contain.
    Unmodeled(String),
    /// A modelled field with a value of the wrong type.
    Malformed(String),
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

impl std::fmt::Display for CeilingViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tools { extra } => write!(f, "tools exceed the parent's: {}", extra.join(",")),
            Self::NestedAgent => f.write_str("a child may not hold the agent tool"),
            Self::Policy => f.write_str("policy is more permissive than the parent's"),
            Self::Profile => f.write_str("profile must equal the parent's"),
            Self::Path { path, why } => write!(f, "trusted path refused ({why:?}): {path}"),
            Self::Sandbox => f.write_str("sandbox must equal the parent's"),
            Self::Unmodeled(field) => write!(f, "field not modelled by the ceiling: {field}"),
            Self::Malformed(field) => write!(f, "field has the wrong type: {field}"),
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
    #[must_use]
    pub fn new(parent: Capabilities, normalize: fn(&str) -> String) -> Self {
        Self { parent, normalize }
    }

    /// Mint a [`Granted`] iff `req ⊑ ceiling`; fail closed otherwise.
    pub fn admit(&self, req: &Request) -> Result<Granted, CeilingViolation> {
        let p = &self.parent;
        let mut tools: BTreeSet<String> = match &req.tools {
            None => p.tools.clone(),
            Some(list) => {
                let want: BTreeSet<String> = list.iter().map(|t| (self.normalize)(t)).collect();
                if want.contains(AGENT_TOOL) {
                    return Err(CeilingViolation::NestedAgent);
                }
                if want.contains(MAILBOX_TOOL) {
                    return Err(CeilingViolation::Unmodeled(MAILBOX_TOOL.into()));
                }
                let extra: Vec<String> = want.difference(&p.tools).cloned().collect();
                if !extra.is_empty() {
                    return Err(CeilingViolation::Tools { extra });
                }
                want
            }
        };
        tools.remove(AGENT_TOOL);
        tools.remove(MAILBOX_TOOL);

        let (policy, policy_explicit) = match req.policy.as_deref() {
            None => (p.policy, p.policy_explicit),
            Some(s) => match PolicyLevel::parse(s) {
                Some(level) if level <= p.policy => (level, level != p.policy || p.policy_explicit),
                _ => return Err(CeilingViolation::Policy),
            },
        };

        let profile_ok = |s: &str| {
            (1..=64).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        };
        let profile = match &req.profile {
            None => p.profile.clone(),
            Some(s) if profile_ok(s) && p.profile.as_deref() == Some(s) => Some(s.clone()),
            Some(_) => return Err(CeilingViolation::Profile),
        };

        let trusted_paths = match &req.trusted_paths {
            None => (p.trusted_paths.iter())
                .map(|r| utf8(r, &r.to_string_lossy()))
                .collect::<Result<_, _>>()?,
            Some(list) => self.narrow_paths(list)?,
        };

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
            mailbox: p
                .session_id
                .clone()
                .map(|parent_session_id| ParentChannel { parent_session_id }),
        })
    }

    /// Every requested path, canonicalised, must sit under a parent root held as is; the canonical
    /// form is rendered (a `..` or symlink cannot widen it, C8, C9).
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

fn utf8(p: &std::path::Path, shown: &str) -> Result<String, CeilingViolation> {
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

    /// The only producer of a child's `--tools`, capability tail and mailbox env. Order is the
    /// legacy one (`agent_child_args` + `child_passthrough`), so argv stays byte-identical.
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

/// A rendered, inert child launch: argv and env data only. Not `Clone`; fields private. It has
/// no spawn method in this slice (P3-a1b adds the guarded one), and nothing outside this module
/// can construct one except through [`Granted::render`].
///
/// ```compile_fail
/// fn clone_it(p: chela_kernel::capability::PreparedSpawn) { let _ = p.clone(); }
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
        p.profile = Some("readonly".into());
        assert!(argv(p.clone(), &Request::default())
            .windows(2)
            .any(|w| w == ["--profile", "readonly"]));
        for bad in ["other", "readonly --policy allow-all"] {
            let r = req(json!({"profile": bad}));
            assert_eq!(admit(p.clone(), &r).unwrap_err(), CeilingViolation::Profile);
        }
        assert_eq!(
            admit(parent(), &req(json!({"profile": "x"}))).unwrap_err(),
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
            CeilingViolation::Sandbox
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
    fn render_scrubs_inherited_trusted_paths_and_policy_override() {
        let r = admit(parent(), &Request::default()).unwrap().render();
        assert!(r.env_remove().contains(&"CHELA_TRUSTED_PATHS".to_owned()));
        assert!(r.env_remove().contains(&"CHELA_POLICY_OVERRIDE".to_owned()));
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
        for root in [link.clone(), PathBuf::from("a")] {
            let mut p = parent();
            p.trusted_paths = vec![root];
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
        ] {
            let want = CeilingViolation::Malformed(key.into());
            assert_eq!(Request::from_json(&v).unwrap_err(), want);
        }
    }

    #[test]
    fn render_keeps_legacy_flag_order() {
        let mut p = parent();
        p.trusted_paths = vec!["/tmp".into()];
        p.sandbox = Some("read-only".into());
        p.gh_flags = strs(&["--allow-gh"]);
        p.tmux_flags = strs(&["--allow-tmux", "/s"]);
        p.profile = Some("ro".into());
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
                "ro",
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
        assert_eq!(
            none.env_remove(),
            [
                "CHELA_PARENT_SESSION_ID",
                "CHELA_TRUSTED_PATHS",
                "CHELA_POLICY_OVERRIDE"
            ]
        );
        assert!(none.env_set().is_empty());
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
        assert_eq!(
            with.env_remove(),
            ["CHELA_TRUSTED_PATHS", "CHELA_POLICY_OVERRIDE"]
        );
    }
}
