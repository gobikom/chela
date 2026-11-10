//! Read-only, all-or-nothing model registry (agent-devops#1348 contract v1).
use serde_yaml_ng::{Mapping, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq, Eq)]
pub enum Lookup {
    Found(PathBuf),
    Missing,
    ExplicitMissing(PathBuf),
}

pub fn locate(flag: Option<&Path>, env: Option<String>, home_cfg: PathBuf) -> Lookup {
    if let Some(path) = flag
        .map(Path::to_path_buf)
        .or_else(|| env.map(PathBuf::from))
    {
        return if path.is_file() {
            Lookup::Found(path)
        } else {
            Lookup::ExplicitMissing(path)
        };
    }
    let path = home_cfg.join("soul-orchestra/models.lastgood.yaml");
    if path.is_file() {
        Lookup::Found(path)
    } else {
        Lookup::Missing
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Alias {
    pub model: String,
    pub paid: bool,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Registry {
    pub aliases: BTreeMap<String, Alias>,
    pub fallbacks: BTreeMap<String, Vec<String>>,
    pub platform_defaults: BTreeMap<String, String>,
    pub warnings: Vec<String>,
}

fn map(value: &Value) -> Result<&Mapping, String> {
    value.as_mapping().ok_or_else(|| "expected mapping".into())
}
fn field<'a>(map: &'a Mapping, key: &str) -> Result<&'a Value, String> {
    map.get(Value::String(key.into()))
        .ok_or_else(|| format!("missing {key}"))
}
fn text<'a>(map: &'a Mapping, key: &str) -> Result<&'a str, String> {
    field(map, key)?
        .as_str()
        .ok_or_else(|| format!("{key} must be a string"))
}
fn name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c))
}
fn model(s: &str) -> bool {
    !s.is_empty()
        && !s.contains("..")
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_./[]-".contains(&c))
}
// Denylist beyond the contract's sk-/ghp_ examples (review round 1, security-reviewer).
const VALUE_SHAPED_PREFIXES: &[&str] = &[
    "sk-", "ghp_", "gsk_", "xai-", "glpat-", "ya29.", "hf_", "pat_", "akia", "AKIA",
];
fn key_ref(s: &str) -> bool {
    if s.is_empty() || VALUE_SHAPED_PREFIXES.iter().any(|p| s.starts_with(p)) {
        return false;
    }
    if !s
        .bytes()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c))
    {
        return false;
    }
    // Round 2: the prior >40-char/uppercase-or-+/= check was unreachable (this charset has
    // neither), so a long hex/base32 secret was silently accepted. A descriptive name is
    // separator-delimited words; reject an unseparated alnum run over 24 bytes instead.
    s.split(['.', '_', '-']).map(str::len).max().unwrap_or(0) <= 24
}
fn unknown(
    map: &Mapping,
    allowed: &[&str],
    prefix: &str,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    for key in map.keys() {
        let key = key
            .as_str()
            .ok_or_else(|| format!("{prefix} key must be a string"))?;
        if !allowed.contains(&key) {
            warnings.push(format!("{prefix} unknown key {key}"));
        }
    }
    Ok(())
}

/// Refuse a hostile/corrupt file before parsing. A real registry is a few hundred bytes.
const MAX_REGISTRY_BYTES: u64 = 16 * 1024;
/// Round 2: the byte cap alone doesn't bound parse time (serde_yaml_ng's own 128-level
/// recursion check still costs ~114s CPU on a 262 KiB nested-bracket payload). O(n)
/// pre-scan rejects excess `[`/`{` nesting before the parser sees it; generous, not tight.
const MAX_FLOW_NESTING: u32 = 20;

/// Round 3: serde_yaml_ng resolves anchors/aliases by replay — each `*alias` jump
/// materializes and retains the anchored subtree, so a ~12 KiB anchor-doubling document
/// (billion-laughs) amplifies past both caps above with flow depth 1 (measured: a
/// 12,424-byte bomb exhausted a 2 GB ulimit while the 600-byte fixture parsed in 147 µs).
/// The registry grammar's validated charsets (`name`, `model`, `key_ref`) never contain
/// `&` or `*`, so rejecting both indicator bytes outright is lossless for real files —
/// conservative, like the nesting scan (a stray `&` in a comment also refuses).
fn contains_anchor_or_alias(content: &str) -> bool {
    content.bytes().any(|b| b == b'&' || b == b'*')
}

fn excessive_nesting(content: &str) -> bool {
    let mut depth: u32 = 0;
    for b in content.bytes() {
        match b {
            b'[' | b'{' => {
                depth += 1;
                if depth > MAX_FLOW_NESTING {
                    return true;
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

pub fn load(path: &Path) -> Result<Registry, String> {
    let len = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
    if len > MAX_REGISTRY_BYTES {
        return Err(format!(
            "{} bytes exceeds the {MAX_REGISTRY_BYTES}-byte registry size limit",
            len
        ));
    }
    let content = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    if excessive_nesting(&content) {
        return Err(format!(
            "nesting exceeds the {MAX_FLOW_NESTING}-level limit (possible parser-time abuse)"
        ));
    }
    if contains_anchor_or_alias(&content) {
        return Err(
            "YAML anchors/aliases are not permitted in the registry (possible parser-time amplification)"
                .into(),
        );
    }
    parse(&content)
}

pub fn parse(content: &str) -> Result<Registry, String> {
    let value: Value = serde_yaml_ng::from_str(content).map_err(|e| e.to_string())?;
    let root = map(&value)?;
    if field(root, "version")?.as_u64() != Some(1) {
        return Err("version must be 1".into());
    }
    let mut registry = Registry {
        aliases: BTreeMap::new(),
        fallbacks: BTreeMap::new(),
        platform_defaults: BTreeMap::new(),
        warnings: Vec::new(),
    };
    unknown(
        root,
        &["version", "aliases", "fallbacks", "platform_defaults"],
        "top-level",
        &mut registry.warnings,
    )?;
    for (key, value) in map(field(root, "aliases")?)? {
        let alias = key.as_str().ok_or("alias name must be a string")?;
        if !name(alias) {
            return Err(format!("invalid alias name {alias}"));
        }
        let entry = map(value).map_err(|e| format!("alias {alias}: {e}"))?;
        unknown(
            entry,
            &[
                "provider",
                "model",
                "auth",
                "billing",
                "key_ref",
                "max_task_usd",
            ],
            alias,
            &mut registry.warnings,
        )?;
        if !["anthropic", "openai-codex", "zai", "agent"].contains(&text(entry, "provider")?) {
            return Err(format!("alias {alias}: invalid provider"));
        }
        let target = text(entry, "model")?;
        if !model(target) {
            return Err(format!("alias {alias}: invalid model"));
        }
        let auth = text(entry, "auth")?;
        if !["subscription-oauth", "api-key", "zai-key"].contains(&auth) {
            return Err(format!("alias {alias}: invalid auth"));
        }
        let billing = entry
            .get(Value::String("billing".into()))
            .map(|_| text(entry, "billing"))
            .transpose()?
            .unwrap_or("included");
        if !["paid", "included"].contains(&billing) {
            return Err(format!("alias {alias}: invalid billing"));
        }
        let key = entry
            .get(Value::String("key_ref".into()))
            .map(|_| text(entry, "key_ref"))
            .transpose()?;
        if let Some(key) = key {
            if !key_ref(key) {
                return Err(format!("alias {alias}: invalid key_ref"));
            }
        }
        if auth == "api-key" && (billing != "paid" || key.is_none()) {
            return Err(format!(
                "alias {alias}: api-key requires paid billing and key_ref"
            ));
        }
        if let Some(limit) = entry.get(Value::String("max_task_usd".into())) {
            if !limit.is_null() && limit.as_f64().is_none() {
                return Err(format!(
                    "alias {alias}: max_task_usd must be a number or null"
                ));
            }
        }
        registry.aliases.insert(
            alias.into(),
            Alias {
                model: target.into(),
                paid: billing == "paid",
            },
        );
    }
    for (key, value) in map(field(root, "fallbacks")?)? {
        let chain = key.as_str().ok_or("fallback name must be a string")?;
        let entries = value
            .as_sequence()
            .ok_or_else(|| format!("fallback {chain} must be a list"))?;
        if entries.len() > 5 {
            return Err(format!("fallback {chain} has more than 5 entries"));
        }
        let entries = entries
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("fallback {chain} entry must be a string"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        registry.fallbacks.insert(chain.into(), entries);
    }
    for (chain, entries) in &registry.fallbacks {
        if entries
            .iter()
            .any(|entry| registry.fallbacks.contains_key(entry))
        {
            return Err(format!("fallback {chain} references another chain"));
        }
    }
    for (key, value) in map(field(root, "platform_defaults")?)? {
        let platform = key.as_str().ok_or("platform must be a string")?;
        if !["codex", "thclaws", "chela", "claude_code"].contains(&platform) {
            return Err(format!("invalid platform {platform}"));
        }
        let alias = value
            .as_str()
            .ok_or("platform default must be an alias string")?;
        if !registry.aliases.contains_key(alias) {
            return Err(format!("platform {platform}: unknown alias {alias}"));
        }
        registry
            .platform_defaults
            .insert(platform.into(), alias.into());
    }
    Ok(registry)
}
impl Registry {
    pub fn resolve(&self, name: &str) -> String {
        self.aliases
            .get(name)
            .map_or_else(|| name.to_owned(), |a| a.model.clone())
    }
    pub fn fallback(&self, chain: &str) -> Option<Vec<String>> {
        self.fallbacks
            .get(chain)
            .map(|entries| entries.iter().map(|name| self.resolve(name)).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const FIXTURE: &str = include_str!("../tests/fixtures/models.v1.yaml");
    #[test]
    fn shared_vectors_v1_to_v4() {
        let r = parse(FIXTURE).unwrap();
        assert_eq!(r.resolve("gpt-default"), "chatgpt-codex/gpt-6-sol");
        assert_eq!(r.resolve("claude-sonnet-5"), "claude-sonnet-5");
        assert_eq!(
            r.fallback("glm-chain"),
            Some(vec!["claude-sonnet-5".into()])
        );
        assert_eq!(r.fallback("empty-chain"), Some(vec![]));
    }
    #[test]
    fn shared_vectors_v6_to_v11() {
        for (from, to) in [
            ("version: 1", "version: 2"),
            ("gpt-default:", "Bad Name:"),
            ("key_ref: anthropic-chela-api-key", "key_ref: sk-abc123"),
            ("glm-chain: [claude-default]", "glm-chain: [a,b,c,d,e,f]"),
        ] {
            assert!(parse(&FIXTURE.replace(from, to)).is_err(), "{to}");
        }
        assert!(parse(&FIXTURE.replace(
            "billing: paid, key_ref: anthropic-chela-api-key, ",
            "billing: paid, "
        ))
        .is_err());
        let r = parse(&FIXTURE.replace(
            "auth: subscription-oauth}",
            "auth: subscription-oauth, foo: 1}",
        ))
        .unwrap();
        assert_eq!(r.resolve("gpt-default"), "chatgpt-codex/gpt-6-sol");
        assert!(r.warnings.iter().any(|w| w.contains("foo")));
    }
    #[test]
    fn key_ref_rejects_more_value_shapes_without_false_positives() {
        for value in [
            "sk-ant-api03-REAL",
            "ghp_abcdef1234567890",
            "gsk_abcdefghijklmnop",
            "xai-abcdefghijklmnop",
            "glpat-abcdefghijklmno",
            "ya29.a0afb-fake-token",
            "hf_abcdefghijklmnopqrstuvwxyz",
        ] {
            assert!(!super::key_ref(value), "should reject {value}");
        }
        assert!(super::key_ref(
            "anthropic-chela-api-key-devlead-glm-production-host"
        ));
        for value in [
            "a3f9c1e7b20d4856af91c3e0d7b62f48a1c95e3f7d0b8426ce1f9a35d7042b68",
            "d41d8cd98f00b204e9800998ecf8427e",
            "mfrggzdfmztwq2lknnwg23tpobyxe43uov3ho5dfnvxw443uoj2a",
        ] {
            assert!(!super::key_ref(value), "should reject {value}");
        }
    }
}

#[cfg(test)]
mod lookup_tests {
    use super::*;
    #[test]
    fn flag_beats_env_and_env_beats_default() {
        let root =
            std::env::temp_dir().join(format!("chela-registry-lookup-{}", std::process::id()));
        std::fs::create_dir_all(root.join("soul-orchestra")).unwrap();
        let flag = root.join("flag.yaml");
        let env = root.join("env.yaml");
        let default = root.join("soul-orchestra/models.lastgood.yaml");
        for path in [&flag, &env, &default] {
            std::fs::write(path, "version: 1").unwrap();
        }
        assert_eq!(
            locate(
                Some(&flag),
                Some(env.to_string_lossy().into_owned()),
                root.clone()
            ),
            Lookup::Found(flag)
        );
        assert_eq!(
            locate(None, Some(env.to_string_lossy().into_owned()), root.clone()),
            Lookup::Found(env)
        );
        assert_eq!(locate(None, None, root.clone()), Lookup::Found(default));
        assert!(matches!(
            locate(Some(&root.join("missing")), None, root.clone()),
            Lookup::ExplicitMissing(_)
        ));
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn invalid_fields_and_chain_of_chain_fail_closed() {
        let base = include_str!("../tests/fixtures/models.v1.yaml");
        for edited in [
            base.replace("provider: zai", "provider: unknown"),
            base.replace("auth: zai-key", "auth: unknown"),
            base.replace("model: glm-5.3", "model: ../secret"),
            base.replace("glm-chain: [claude-default]", "glm-chain: [empty-chain]"),
            base.replace("max_task_usd: null", "max_task_usd: nope"),
        ] {
            assert!(parse(&edited).is_err());
        }
    }
    #[test]
    fn load_refuses_oversized_and_deeply_nested_files() {
        let root =
            std::env::temp_dir().join(format!("chela-registry-abuse-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let big = root.join("big.yaml");
        std::fs::write(&big, "x".repeat(super::MAX_REGISTRY_BYTES as usize + 1)).unwrap();
        assert!(load(&big).unwrap_err().contains("exceeds"));
        let nested = root.join("nested.yaml");
        let brackets = "[".repeat(super::MAX_FLOW_NESTING as usize + 1);
        std::fs::write(
            &nested,
            format!(
                "version: 1
aliases: {brackets}"
            ),
        )
        .unwrap();
        assert!(load(&nested).unwrap_err().contains("nesting exceeds"));
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn load_rejects_anchor_alias_documents_before_parsing() {
        let root =
            std::env::temp_dir().join(format!("chela-registry-anchor-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        // Small anchor-doubling document: flow depth 1, well under the byte cap — only the
        // anchor/alias pre-scan rejects it, before serde_yaml_ng ever sees the content.
        let anchored = root.join("anchored.yaml");
        std::fs::write(
            &anchored,
            "version: 1\nbase: &base [0, 0]\naliases:\n  a:\n    model: *base\n",
        )
        .unwrap();
        assert!(load(&anchored)
            .unwrap_err()
            .contains("anchors/aliases are not permitted"));
        std::fs::remove_dir_all(root).unwrap();
    }
}
