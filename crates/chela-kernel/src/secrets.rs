use std::collections::HashMap;
use std::path::{Path, PathBuf};

use chela_context::redactor::SecretRedactor;

const MAX_SOURCE_SIZE: u64 = 1_024 * 1_024; // 1 MiB

/// Exact keys refused unless in `override_reserved`: the Claude CLI's own. Provider keys are not.
const EXACT_RESERVED: &[&str] = &["CLAUDE_CONFIG_HOME", "CLAUDE_CODE_OAUTH_TOKEN"];

/// Prefixes refused unless in `override_reserved`; same list as bash.rs SCRUBBED_ENV_PREFIXES.
const PREFIX_RESERVED: &[&str] = &["ANTHROPIC_", "CHELA_"];

/// Additional control keys dangerous to inject into child environments.
const CONTROL_KEYS: &[&str] = &[
    "HOME",
    "TMPDIR",
    "PATH",
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "SHELL",
    "BASH_ENV",
    "ENV",
    "CDPATH",
    "IFS",
    "GLOBIGNORE",
    "PYTHONPATH",
    "RUBYLIB",
    "NODE_PATH",
    "PERL5LIB",
];

fn is_reserved_key(key: &str) -> bool {
    EXACT_RESERVED.contains(&key)
        || PREFIX_RESERVED.iter().any(|p| key.starts_with(p))
        || CONTROL_KEYS.contains(&key)
}

/// A single secret source entry in the config.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretSource {
    pub path: String,
    #[serde(default = "default_format")]
    pub format: String,
    pub env_var: Option<String>,
    #[serde(default)]
    pub override_reserved: Vec<String>,
}

fn default_format() -> String {
    "dotenv".to_string()
}

/// Top-level secrets config, loaded from `~/.config/chela/secrets.yaml`
/// (or `~/.config/chela/secrets.json`).
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretsConfig {
    #[serde(default)]
    pub sources: Vec<SecretSource>,
    #[serde(default)]
    pub secret_dirs: Vec<String>,
}

/// Result of loading secrets: the env vars to inject and the redactor.
pub struct LoadedSecrets {
    pub env_vars: HashMap<String, String>,
    pub redactor: SecretRedactor,
    pub source_paths: Vec<PathBuf>,
    pub secret_dirs: Vec<PathBuf>,
    pub warnings: Vec<String>,
    /// A dotenv line was not `NAME=value`, so a secret on it is not in the redactor.
    pub unread_line: bool,
}

/// Refs #541: the `file` secrets plus the provider credentials in `env`. A name counts when the
/// shared child-env credential list or its prefix family names it AND it ends like a secret, so
/// never `*_HOME` or `*_BASE_URL`; names compare upper-cased, as Windows reads them. The value
/// is trimmed as the provider reads it and needs 20 bytes: a placeholder key for a local or
/// proxy endpoint is a short ordinary word, a real provider key is longer. Non-UTF-8 is skipped.
pub fn redactor_with_env(
    file: &HashMap<String, String>,
    env: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> SecretRedactor {
    use chela_policy::child_env::{CREDENTIAL_ENV_KEYS as KEYS, CREDENTIAL_ENV_PREFIXES as FAMILY};
    let mut known = file.clone();
    for (name, value) in env {
        let name = name.to_string_lossy().to_ascii_uppercase();
        let named = KEYS.contains(&&*name) || FAMILY.iter().any(|p| name.starts_with(p));
        let ends = ["_API_KEY", "_TOKEN", "_SECRET", "_PASSWORD"].map(|e| name.ends_with(e));
        let value = value.to_str().map_or("", str::trim);
        if named && ends.contains(&true) && value.len() >= 20 && !known.values().any(|v| v == value)
        {
            let free = |n: &usize| !known.contains_key(&("env:".repeat(*n) + &name));
            let n = (0..).find(free).unwrap_or(0);
            known.insert("env:".repeat(n) + &name, value.into());
        }
    }
    SecretRedactor::new(&known)
}

/// Load secrets from the config file, returning env vars + redactor + metadata.
pub fn load_secrets(config_path: Option<&Path>) -> Result<LoadedSecrets, String> {
    let config_path = match config_path {
        Some(p) => p.to_path_buf(),
        None => {
            let candidates = [
                dirs_config().join("chela/secrets.yaml"),
                dirs_config().join("chela/secrets.json"),
            ];
            match candidates
                .iter()
                .find_map(|path| match path.try_exists() {
                    Ok(false) => None,
                    Ok(true) => Some(Ok(path.clone())),
                    Err(error) => Some(Err(format!("cannot inspect {}: {error}", path.display()))),
                })
                .transpose()?
                // A link to a missing file or folder is a broken config, not "no config".
                .or_else(|| {
                    let broken = |path: &Path| path.is_symlink() && !path.exists();
                    let found = candidates.iter().find(|path| path.ancestors().any(broken));
                    found.cloned()
                }) {
                Some(path) => path,
                None => {
                    return Ok(LoadedSecrets {
                        env_vars: HashMap::new(),
                        redactor: redactor_with_env(&HashMap::new(), std::env::vars_os()),
                        source_paths: Vec::new(),
                        secret_dirs: Vec::new(),
                        warnings: Vec::new(),
                        unread_line: false,
                    });
                }
            }
        }
    };

    if !config_path.exists() {
        return Err(format!(
            "secrets config not found: {}",
            config_path.display()
        ));
    }

    let content = std::fs::read_to_string(&config_path)
        .map_err(|e| format!("cannot read {}: {e}", config_path.display()))?;

    let config: SecretsConfig = if config_path.extension().is_some_and(|e| e == "json") {
        serde_json::from_str(&content).map_err(|error| {
            format!(
                "invalid JSON in {}: {}",
                config_path.display(),
                serde_json_position(&error)
            )
        })?
    } else {
        serde_yaml_parse(&content)
            .map_err(|e| format!("invalid YAML in {}: {e}", config_path.display()))?
    };

    let mut env_vars = HashMap::new();
    let mut replaced = Vec::new();
    let mut source_paths = Vec::new();
    let mut warnings = Vec::new();
    let mut unread_line = false;

    for source in &config.sources {
        let path = expand_tilde(&source.path);
        if !path.exists() {
            return Err(format!("secret source not found: {}", path.display()));
        }
        let meta =
            std::fs::metadata(&path).map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
        if meta.len() > MAX_SOURCE_SIZE {
            return Err(format!(
                "source {} exceeds 1 MiB limit ({} bytes)",
                path.display(),
                meta.len()
            ));
        }

        source_paths.push(path.clone());

        let file_content = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;

        match source.format.as_str() {
            "dotenv" => {
                for line in file_content.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    if let Some((key, value)) = parse_dotenv_line(line) {
                        unread_line |= !dotenv_value_is_plain(line);
                        validate_key_and_insert(
                            &key,
                            &value,
                            &source.override_reserved,
                            &mut env_vars,
                            &mut replaced,
                            &mut warnings,
                        )?;
                    } else {
                        unread_line = true;
                    }
                }
            }
            "raw" => {
                let key = source.env_var.as_deref().ok_or_else(|| {
                    format!("source {} with format=raw requires env_var", path.display())
                })?;
                let value = file_content.trim_end_matches('\n').to_string();
                if value.is_empty() || value.contains('\0') {
                    return Err(format!(
                        "source {} has empty or NUL-containing value",
                        path.display()
                    ));
                }
                validate_key_and_insert(
                    key,
                    &value,
                    &source.override_reserved,
                    &mut env_vars,
                    &mut replaced,
                    &mut warnings,
                )?;
            }
            other => {
                return Err(format!(
                    "unknown format `{other}` in source {}",
                    path.display()
                ));
            }
        }
    }

    let secret_dirs: Vec<PathBuf> = config.secret_dirs.iter().map(|d| expand_tilde(d)).collect();

    // The last source wins for children, but an earlier value is still a secret to mask.
    let mut known = env_vars.clone();
    let mut next = 0..;
    for (key, value) in replaced {
        let mut names = next.by_ref().map(|n: usize| format!("{key}:replaced:{n}"));
        if let Some(name) = names.find(|name| !known.contains_key(name)) {
            known.insert(name, value);
        }
    }
    let redactor = redactor_with_env(&known, std::env::vars_os());

    Ok(LoadedSecrets {
        env_vars,
        redactor,
        source_paths,
        secret_dirs,
        warnings,
        unread_line,
    })
}

fn validate_key_and_insert(
    key: &str,
    value: &str,
    override_reserved: &[String],
    env_vars: &mut HashMap<String, String>,
    replaced: &mut Vec<(String, String)>,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    if value.is_empty() || value.contains('\0') {
        return Err(format!("key `{key}` has empty or NUL-containing value"));
    }
    if is_reserved_key(key) {
        if override_reserved.contains(&key.to_string()) {
            warnings.push(format!(
                "WARNING: injecting reserved key `{key}` (override_reserved)"
            ));
        } else {
            return Err(format!(
                "key `{key}` is reserved (a Claude CLI, ANTHROPIC_, CHELA_ or process-control name). \
                 Add to override_reserved to force."
            ));
        }
    }
    if let Some(old) = env_vars.insert(key.to_string(), value.to_string()) {
        if old != value {
            replaced.push((key.to_string(), old));
        }
    }
    Ok(())
}

fn parse_dotenv_line(line: &str) -> Option<(String, String)> {
    let line = line.strip_prefix("export ").unwrap_or(line);
    let (key, rest) = line.split_once('=')?;
    let key = key.trim();
    if key.is_empty() {
        return None;
    }
    let mut value = rest.trim().to_string();
    // Strip surrounding quotes
    if value.len() > 1
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        value = value[1..value.len() - 1].to_string();
    }
    Some((key.to_string(), value))
}

/// False when another dotenv reader could take the value for something else than the parser above
/// does: a comment behind it, an open quote, a quote or an escape inside quotes.
fn dotenv_value_is_plain(line: &str) -> bool {
    let value = line.split_once('=').map_or("", |(_, value)| value.trim());
    match value.chars().next() {
        Some(quote @ ('"' | '\'')) => {
            let inner = value[1..].strip_suffix(quote);
            inner.is_some_and(|v| !v.contains(quote) && (quote == '\'' || !v.contains('\\')))
        }
        _ => !value.contains([' ', '\t', '#', '"', '\'', '\\']),
    }
}

fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(path)
}

fn dirs_config() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::var_os("HOME")
                .map(|h| PathBuf::from(h).join(".config"))
                .unwrap_or_else(|| PathBuf::from("/tmp/.config"))
        })
}

fn serde_yaml_parse(content: &str) -> Result<SecretsConfig, String> {
    // Minimal YAML-subset parser for the secrets config.
    // The config is simple enough (flat keys, arrays of objects) that we
    // convert to JSON and parse with serde_json.
    //
    // For a real YAML parser we'd add the `serde_yaml` dep, but this avoids
    // a new dependency for a config that will rarely be complex.
    let json = yaml_subset_to_json(content)?;
    serde_json::from_str(&json).map_err(|error| serde_json_position(&error))
}

/// Position-only text for a `serde_json` error: a serde error can quote the
/// value it rejected, so the message carries the line and column only.
fn serde_json_position(error: &serde_json::Error) -> String {
    format!(
        "invalid secrets config at line {}, column {}",
        error.line(),
        error.column()
    )
}

fn yaml_subset_to_json(yaml: &str) -> Result<String, String> {
    let mut result = String::from("{");
    let mut first_top = true;
    let mut lines = yaml.lines().enumerate().peekable();
    let mut in_array = false;
    let mut array_key = String::new();
    let mut array_items: Vec<String> = Vec::new();
    let mut current_obj: Vec<String> = Vec::new();

    while let Some((line_no, line)) = lines.next() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let indent = line.len() - line.trim_start().len();

        if indent == 0 && trimmed.ends_with(':') {
            if in_array {
                flush_array(
                    &mut result,
                    &array_key,
                    &mut array_items,
                    &mut current_obj,
                    &mut first_top,
                );
            }
            let key = trimmed.trim_end_matches(':');
            if let Some((_, next)) = lines.peek() {
                let next_trimmed = next.trim();
                if next_trimmed.starts_with("- ") || next_trimmed == "-" {
                    in_array = true;
                    array_key = key.to_string();
                    array_items.clear();
                    current_obj.clear();
                    continue;
                }
            }
            return Err(format!(
                "unsupported YAML at line {}: scalar key without array body",
                line_no + 1
            ));
        } else if in_array {
            if trimmed.starts_with("- ") {
                if !current_obj.is_empty() {
                    array_items.push(format!("{{{}}}", current_obj.join(",")));
                    current_obj.clear();
                }
                let content = trimmed.strip_prefix("- ").unwrap();
                if let Some((k, v)) = content.split_once(": ") {
                    current_obj.push(format!(
                        "\"{}\":{}",
                        escape_json_key(k.trim()),
                        json_value(v.trim())
                    ));
                } else if !content.is_empty() {
                    array_items.push(json_value(content));
                }
            } else if indent > 0 {
                if let Some((k, v)) = trimmed.split_once(": ") {
                    current_obj.push(format!(
                        "\"{}\":{}",
                        escape_json_key(k.trim()),
                        json_value(v.trim())
                    ));
                } else {
                    return Err(format!("unsupported YAML at line {}", line_no + 1));
                }
            } else {
                return Err(format!("unsupported YAML at line {}", line_no + 1));
            }
        } else {
            return Err(format!("unsupported YAML at line {}", line_no + 1));
        }
    }

    if in_array {
        flush_array(
            &mut result,
            &array_key,
            &mut array_items,
            &mut current_obj,
            &mut first_top,
        );
    }

    result.push('}');
    Ok(result)
}

fn escape_json_key(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn flush_array(
    result: &mut String,
    key: &str,
    items: &mut Vec<String>,
    current_obj: &mut Vec<String>,
    first: &mut bool,
) {
    if !current_obj.is_empty() {
        items.push(format!("{{{}}}", current_obj.join(",")));
        current_obj.clear();
    }
    if !*first {
        result.push(',');
    }
    *first = false;
    result.push_str(&format!(
        "\"{}\":[{}]",
        escape_json_key(key),
        items.join(",")
    ));
}

fn json_value(s: &str) -> String {
    // Boolean / null
    match s {
        "true" | "false" | "null" => return s.to_string(),
        _ => {}
    }
    // Number
    if s.parse::<f64>().is_ok() && !s.is_empty() {
        return s.to_string();
    }
    // String — strip quotes if present
    let unquoted = if s.len() > 1
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    };
    format!(
        "\"{}\"",
        unquoted.replace('\\', "\\\\").replace('"', "\\\"")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_dir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    fn write_file(dir: &Path, name: &str, content: &str) -> PathBuf {
        let path = dir.join(name);
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(content.as_bytes()).unwrap();
        path
    }

    /// Assert no 6-character window of `value` appears in `haystack`.
    fn assert_no_six_char_fragments(haystack: &str, value: &str) {
        let chars: Vec<char> = value.chars().collect();
        for window in chars.windows(6) {
            let fragment: String = window.iter().collect();
            assert!(
                !haystack.contains(&fragment),
                "leaked {fragment} in {haystack}"
            );
        }
    }

    #[test]
    fn reserved_claude_code_oauth_token_rejected() {
        assert!(is_reserved_key("CLAUDE_CODE_OAUTH_TOKEN"));
    }

    #[test]
    fn reserved_anthropic_prefix_rejected() {
        assert!(is_reserved_key("ANTHROPIC_API_KEY"));
        assert!(is_reserved_key("ANTHROPIC_NEW_KEY"));
    }

    #[test]
    fn reserved_chela_prefix_rejected() {
        assert!(is_reserved_key("CHELA_HOME"));
        assert!(is_reserved_key("CHELA_SECRETS_CONFIG"));
    }

    #[test]
    fn non_reserved_key_allowed() {
        assert!(!is_reserved_key("GH_TOKEN"));
        assert!(!is_reserved_key("DATABASE_URL"));
    }

    /// chela#1288 (Q6): of the shared credential list only the Claude CLI's own keys are
    /// reserved; provider keys stay injectable into `bash` on purpose (operator opt-in).
    #[test]
    fn provider_keys_stay_injectable_and_claude_keys_stay_reserved() {
        let reserved: Vec<&str> = chela_policy::child_env::CREDENTIAL_ENV_KEYS
            .iter()
            .copied()
            .filter(|k| is_reserved_key(k))
            .collect();
        assert_eq!(
            reserved,
            vec!["CLAUDE_CONFIG_HOME", "CLAUDE_CODE_OAUTH_TOKEN"]
        );
    }

    /// chela#1288 (Q6): a reserved key is refused by default and injected, with a warning,
    /// only when `override_reserved` lists it.
    #[test]
    fn claude_config_home_is_refused_unless_override_reserved_lists_it() {
        let (mut env_vars, mut warnings) = (HashMap::new(), Vec::new());
        let refused = validate_key_and_insert(
            "CLAUDE_CONFIG_HOME",
            "/tmp/b49-claude",
            &[],
            &mut env_vars,
            &mut Vec::new(),
            &mut warnings,
        );
        assert_eq!(
            refused,
            Err(
                "key `CLAUDE_CONFIG_HOME` is reserved (a Claude CLI, ANTHROPIC_, CHELA_ or \
                 process-control name). Add to override_reserved to force."
                    .to_string()
            )
        );
        assert_eq!((env_vars.len(), warnings.len()), (0, 0));
        let accepted = validate_key_and_insert(
            "CLAUDE_CONFIG_HOME",
            "/tmp/b49-claude",
            &["CLAUDE_CONFIG_HOME".to_string()],
            &mut env_vars,
            &mut Vec::new(),
            &mut warnings,
        );
        assert_eq!(accepted, Ok(()));
        assert_eq!(
            env_vars.get("CLAUDE_CONFIG_HOME").map(String::as_str),
            Some("/tmp/b49-claude")
        );
        assert_eq!(
            warnings,
            vec!["WARNING: injecting reserved key `CLAUDE_CONFIG_HOME` (override_reserved)"]
        );
    }

    #[test]
    fn key_absent_from_parent_still_rejected() {
        // Even if the key doesn't exist in parent env, it's still reserved
        assert!(is_reserved_key("CLAUDE_CONFIG_HOME"));
    }

    #[test]
    fn override_reserved_accepted_with_warning() {
        let mut env_vars = HashMap::new();
        let mut warnings = Vec::new();
        let result = validate_key_and_insert(
            "ANTHROPIC_CUSTOM",
            "value",
            &["ANTHROPIC_CUSTOM".to_string()],
            &mut env_vars,
            &mut Vec::new(),
            &mut warnings,
        );
        assert!(result.is_ok());
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("override_reserved"));
    }

    #[test]
    fn reserved_without_override_errors() {
        let mut env_vars = HashMap::new();
        let mut warnings = Vec::new();
        let result = validate_key_and_insert(
            "ANTHROPIC_API_KEY",
            "value",
            &[],
            &mut env_vars,
            &mut Vec::new(),
            &mut warnings,
        );
        assert!(result.is_err());
    }

    #[test]
    fn empty_value_rejected() {
        let mut env_vars = HashMap::new();
        let mut warnings = Vec::new();
        let result = validate_key_and_insert(
            "KEY",
            "",
            &[],
            &mut env_vars,
            &mut Vec::new(),
            &mut warnings,
        );
        assert!(result.is_err());
    }

    #[test]
    fn nul_value_rejected() {
        let mut env_vars = HashMap::new();
        let mut warnings = Vec::new();
        let result = validate_key_and_insert(
            "KEY",
            "has\0nul",
            &[],
            &mut env_vars,
            &mut Vec::new(),
            &mut warnings,
        );
        assert!(result.is_err());
    }

    #[test]
    fn dotenv_parsing() {
        assert_eq!(
            parse_dotenv_line("KEY=value"),
            Some(("KEY".into(), "value".into()))
        );
        assert_eq!(
            parse_dotenv_line("export KEY=\"quoted\""),
            Some(("KEY".into(), "quoted".into()))
        );
        assert_eq!(
            parse_dotenv_line("KEY='single'"),
            Some(("KEY".into(), "single".into()))
        );
        assert_eq!(parse_dotenv_line("# comment"), None);
        assert_eq!(parse_dotenv_line(""), None);
    }

    #[test]
    fn load_dotenv_source() {
        let dir = temp_dir();
        let secrets_file = write_file(
            dir.path(),
            "test.env",
            "GH_TOKEN=ghp_abc123\nDB_URL=postgres://localhost\n",
        );
        let config = write_file(
            dir.path(),
            "secrets.json",
            &format!(
                r#"{{"sources": [{{"path": "{}", "format": "dotenv"}}], "secret_dirs": []}}"#,
                secrets_file.display()
            ),
        );

        let result = load_secrets(Some(&config)).unwrap();
        assert_eq!(result.env_vars.get("GH_TOKEN").unwrap(), "ghp_abc123");
        assert_eq!(
            result.env_vars.get("DB_URL").unwrap(),
            "postgres://localhost"
        );
        assert!(!result.redactor.is_empty());
    }

    #[test]
    fn load_raw_source() {
        let dir = temp_dir();
        let token_file = write_file(dir.path(), "token", "ghp_raw_token\n");
        let config = write_file(
            dir.path(),
            "secrets.json",
            &format!(
                r#"{{"sources": [{{"path": "{}", "format": "raw", "env_var": "GH_TOKEN"}}], "secret_dirs": []}}"#,
                token_file.display()
            ),
        );

        let result = load_secrets(Some(&config)).unwrap();
        assert_eq!(result.env_vars.get("GH_TOKEN").unwrap(), "ghp_raw_token");
    }

    #[test]
    fn absent_config_no_behavior_change() {
        let result = load_secrets(Some(Path::new("/nonexistent/secrets.yaml")));
        assert!(result.is_err());
    }

    /// B58 fix round 4 (review I2): a parser error names the line only and never
    /// echoes the source text, which can be a credential value.
    #[test]
    fn yaml_error_does_not_echo_the_source_line() {
        let dir = temp_dir();
        let value = "UNSUPPORTEDVALUE_b58fix4_987654";
        let config = write_file(
            dir.path(),
            "secrets.yaml",
            &format!("QA_REGISTERED: {value}\n"),
        );
        let error = match load_secrets(Some(&config)) {
            Ok(_) => panic!("unsupported YAML must fail"),
            Err(error) => error,
        };
        assert!(
            !error.contains("UNSUPPORTEDVALUE"),
            "parser echoed the value: {error}"
        );
        assert!(
            error.contains("unsupported YAML at line 1"),
            "error must name the line: {error}"
        );
    }

    /// B58 fix round 5 (S4): the serde_json fallback must report a position,
    /// never the value it could not deserialize.
    #[test]
    fn json_shape_error_does_not_echo_the_value() {
        let dir = temp_dir();
        let value = "DISTINCTIVESECRETVALUE_987654";
        let config = write_file(
            dir.path(),
            "secrets.yaml",
            &format!("sources:\n  - {value}\n"),
        );
        let error = match load_secrets(Some(&config)) {
            Ok(_) => panic!("a wrong-shape source must fail"),
            Err(error) => error,
        };
        assert!(
            !error.contains("DISTINCTIVESECRETVALUE"),
            "serde error echoed the value: {error}"
        );
        assert!(
            error.contains("line") && error.contains("column"),
            "the error must keep a position: {error}"
        );
    }

    /// B58 fix round 6 (tester F1): a native `secrets.json` error must report a
    /// position only, never a value, for both a wrong shape and a syntax error.
    #[test]
    fn native_json_errors_do_not_echo_the_value() {
        let dir = temp_dir();
        for (name, content, value) in [
            (
                "shape.json",
                r#"{"sources":["R6WrongJSONShapeSecret_453921"]}"#,
                "R6WrongJSONShapeSecret_453921",
            ),
            (
                "syntax.json",
                r#"{"sources":["R6MalformedJSONSecret_89657203"}"#,
                "R6MalformedJSONSecret_89657203",
            ),
        ] {
            let path = write_file(dir.path(), name, content);
            let error = match load_secrets(Some(&path)) {
                Ok(_) => panic!("{name} must fail"),
                Err(error) => error,
            };
            assert!(!error.contains(value), "{name} echoed the value: {error}");
            assert_no_six_char_fragments(&error, value);
            assert!(
                error.contains("line") && error.contains("column"),
                "{name} must keep a position: {error}"
            );
        }
    }

    /// Restores `XDG_CONFIG_HOME` on drop, also when the test panics.
    struct XdgGuard(Option<std::ffi::OsString>);

    impl Drop for XdgGuard {
        fn drop(&mut self) {
            match self.0.take() {
                Some(v) => std::env::set_var("XDG_CONFIG_HOME", v),
                None => std::env::remove_var("XDG_CONFIG_HOME"),
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_default_config_link_is_an_error() {
        let _lock = crate::test_env_lock();
        let _restore = XdgGuard(std::env::var_os("XDG_CONFIG_HOME"));
        for name in ["secrets.yaml", "secrets.json"] {
            let dir = temp_dir();
            std::fs::create_dir(dir.path().join("chela")).unwrap();
            let link = dir.path().join("chela").join(name);
            std::os::unix::fs::symlink(dir.path().join("gone"), link).unwrap();
            std::env::set_var("XDG_CONFIG_HOME", dir.path());
            let error = load_secrets(None).err().unwrap_or_default();
            assert!(
                error.contains("secrets config not found"),
                "{name}: {error}"
            );
        }
        let dir = temp_dir();
        std::os::unix::fs::symlink(dir.path().join("gone"), dir.path().join("chela")).unwrap();
        std::env::set_var("XDG_CONFIG_HOME", dir.path());
        let error = load_secrets(None).err().unwrap_or_default();
        assert!(error.contains("secrets config not found"), "{error}");
    }

    #[test]
    fn a_dotenv_value_that_can_be_read_in_two_ways_marks_the_list_incomplete() {
        let dir = temp_dir();
        for (value, plain) in [
            ("made-up-value-1", true),
            ("\"made up value # 1\"", true),
            ("'made\\up value'", true),
            ("made-up=value==", true),
            ("made-up-value-1 # note", false),
            ("made-up-value-1\t# note", false),
            ("made-up#value", false),
            ("made\\ up", false),
            ("\"made-up-value-1", false),
            ("'made-up-value-1", false),
            ("\"made-up-value-1\" # a \"note\"", false),
            ("\"made-up\\\"value\"", false),
            ("made-up\"value\"", false),
        ] {
            let env = write_file(dir.path(), "a.env", &format!("export KEY={value}\n"));
            let config = serde_json::json!({"sources": [{"path": env}]}).to_string();
            let loaded = load_secrets(Some(&write_file(dir.path(), "s.json", &config))).unwrap();
            assert_eq!(loaded.unread_line, !plain, "{value}");
        }
    }

    #[test]
    fn a_value_replaced_by_a_later_source_is_still_redacted() {
        let dir = temp_dir();
        let values = [
            "first-made-up-value-1",
            "second-made-up-value-2",
            "third-made-up-value-3",
        ];
        let sources: Vec<_> = values
            .iter()
            .enumerate()
            .map(|(i, v)| {
                let text = format!("SHARED_NAME={v}\n");
                serde_json::json!({"path": write_file(dir.path(), &format!("{i}.env"), &text)})
            })
            .collect();
        let config = serde_json::json!({ "sources": sources }).to_string();
        let loaded = load_secrets(Some(&write_file(dir.path(), "s.json", &config))).unwrap();
        assert_eq!(loaded.env_vars, file_of(&[("SHARED_NAME", values[2])]));
        for value in values {
            assert!(!loaded.redactor.redact(value).contains(value), "{value}");
        }
    }

    #[test]
    fn a_replaced_value_never_takes_the_place_of_a_real_name() {
        let dir = temp_dir();
        let text = "KEY=first-made-up-value-1\nKEY=second-made-up-value-2\nKEY:replaced:0=third-made-up-value-3\n";
        let env = write_file(dir.path(), "a.env", text);
        let config = serde_json::json!({"sources": [{"path": env}]}).to_string();
        let loaded = load_secrets(Some(&write_file(dir.path(), "s.json", &config))).unwrap();
        let shown = loaded.redactor.redact(text);
        assert!(!shown.contains("made-up-value"), "{shown}");
    }

    #[test]
    fn many_replaced_values_keep_short_names() {
        let dir = temp_dir();
        let text: String = (0..300)
            .map(|n| format!("KEY=made-up-value-{n:04}\n"))
            .collect();
        let env = write_file(dir.path(), "a.env", &text);
        let config = serde_json::json!({"sources": [{"path": env}]}).to_string();
        let loaded = load_secrets(Some(&write_file(dir.path(), "s.json", &config))).unwrap();
        let shown = loaded.redactor.redact(&text);
        assert!(!shown.contains("made-up-value"), "{shown}");
        assert!(shown.lines().all(|line| line.len() < 60), "{shown}");
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_yaml_link_does_not_hide_a_working_json_config() {
        let _lock = crate::test_env_lock();
        let _restore = XdgGuard(std::env::var_os("XDG_CONFIG_HOME"));
        let dir = temp_dir();
        let chela = dir.path().join("chela");
        std::fs::create_dir(&chela).unwrap();
        std::os::unix::fs::symlink(dir.path().join("gone"), chela.join("secrets.yaml")).unwrap();
        write_file(&chela, "secrets.json", r#"{"secret_dirs": ["/made-up"]}"#);
        std::env::set_var("XDG_CONFIG_HOME", dir.path());
        assert_eq!(
            load_secrets(None).unwrap().secret_dirs,
            [PathBuf::from("/made-up")]
        );
    }

    #[test]
    fn a_lone_quote_is_a_value_and_does_not_panic() {
        for quote in ["'", "\""] {
            let (key, value) = parse_dotenv_line(&format!("KEY={quote}")).unwrap();
            assert_eq!((&*key, &*value), ("KEY", quote));
            let path: String = serde_json::from_str(&json_value(quote)).unwrap();
            assert_eq!(path, quote);
        }
    }

    #[test]
    fn no_default_config_is_noop() {
        // chela#279: under the crate env lock, and the variable is put back afterwards.
        let _lock = crate::test_env_lock();
        let before = std::env::var_os("XDG_CONFIG_HOME");
        {
            let _restore = XdgGuard(before.clone());
            // When no config path is given AND no default config exists, returns empty
            std::env::set_var("XDG_CONFIG_HOME", "/tmp/nonexistent-xdg-test-dir");
            let result = load_secrets(None).unwrap();
            assert!(result.env_vars.is_empty());
            // Refs #541: nothing from a file; only what this process's environment gives.
            let env_only = redactor_with_env(&HashMap::new(), std::env::vars_os());
            assert_eq!(result.redactor.max_value_len(), env_only.max_value_len());
            assert!(redactor_with_env(&HashMap::new(), no_env()).is_empty());
        }
        assert_eq!(
            std::env::var_os("XDG_CONFIG_HOME"),
            before,
            "XDG_CONFIG_HOME leaked"
        );
    }

    // ---- Refs #541: provider credentials given by the environment are known secrets ----

    use chela_context::redactor::StreamingRedactor;
    use std::ffi::OsString;

    /// The secret names of the shared credential list and of its prefix family.
    const INCLUDED: [&str; 13] = [
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "ANTHROPIC_FUTURE_SECRET",
        "ANTHROPIC_PROXY_PASSWORD",
        "CLAUDE_CODE_OAUTH_TOKEN",
        "TAVILY_API_KEY",
        "BRAVE_SEARCH_API_KEY",
        "HAL_API_KEY",
        "DEEPSEEK_API_KEY",
        "OPENCODE_API_KEY",
        "OPENAI_API_KEY",
        "GLM_API_KEY",
        "GROK_SUB_TOKEN",
    ];

    fn no_env() -> Vec<(OsString, OsString)> {
        Vec::new()
    }

    fn env_of(pairs: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        pairs
            .iter()
            .map(|(name, value)| (OsString::from(name), OsString::from(value)))
            .collect()
    }

    fn file_of(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect()
    }

    /// Every sink the redactor serves, as text: the exact-value pass, the display sinks, the
    /// preview, the incomplete-capture guard, the json walk and the stream in `chunk`-char deltas.
    fn sinks(r: &SecretRedactor, text: &str, chunk: usize) -> Vec<(&'static str, String)> {
        let mut json =
            serde_json::json!({"content": text, "outer": {"text": [text, {"output": text}]}});
        r.redact_value(&mut json, &["content", "text", "output"]);
        let mut stream = StreamingRedactor::new(r.clone());
        let mut streamed = String::new();
        let chars: Vec<char> = text.chars().collect();
        for delta in chars.chunks(chunk.max(1)) {
            streamed.extend(stream.push(&delta.iter().collect::<String>()));
        }
        streamed.extend(stream.finish());
        vec![
            ("redact", r.redact(text)),
            ("display", r.redact_for_display(text)),
            ("display_json", r.redact_for_display_json(text)),
            ("separated", r.redact_separated(text)),
            ("display_safe", r.display_safe(text)),
            ("one_line_safe", r.one_line_safe(text)),
            ("preview", format!("{:?}", r.preview(text))),
            (
                "incomplete_guard",
                r.redact_with_incomplete_guard(text, true),
            ),
            ("json_value", json.to_string()),
            ("stream", streamed),
        ]
    }

    /// A key no pattern scrubber knows, and one with the bytes url-encoding and json change.
    const PLAIN_KEY: &str = "zq7lw0xn4tt9rk2vb6hy8jd3";
    const ODD_KEY: &str = "pk+Zq7/Lw0=Xn4 \"Tt9\\Rk2&Vb6";

    fn url_encoded(value: &str) -> String {
        value
            .bytes()
            .map(|b| match b {
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' => (b as char).to_string(),
                _ => format!("%{b:02X}"),
            })
            .collect()
    }

    fn shapes(key: &str) -> Vec<String> {
        let json = serde_json::to_string(key).unwrap();
        vec![
            format!("401 from the provider: the key {key} was refused"),
            format!("refused \"{key}\" and '{key}' and `{key}`"),
            format!("{{\"error\":{{\"message\":\"no such key\",\"key\":{json}}}}}"),
            format!(
                "{{\"body\":{}}}",
                serde_json::to_string(&format!("{{\"key\":{json}}}")).unwrap()
            ),
            format!(
                "GET https://api.example.test/v1?k={}&x=1 refused",
                url_encoded(key)
            ),
            format!("first line\nkey={key}\nlast line"),
        ]
    }

    /// The problem itself: with no secrets file the key is on the line; given by an included
    /// name it is masked in every sink, in every shape.
    #[test]
    fn env_key_of_an_included_name_is_masked_in_every_sink() {
        let none = SecretRedactor::new(&HashMap::new());
        assert!(none
            .redact_for_display(&shapes(PLAIN_KEY)[0])
            .contains(PLAIN_KEY));
        for name in INCLUDED {
            let head = redactor_with_env(&HashMap::new(), env_of(&[(name, PLAIN_KEY)]));
            for text in shapes(PLAIN_KEY) {
                assert!(head.contains_secret(&text), "{name}: {text}");
                for (sink, out) in sinks(&head, &text, 7) {
                    assert!(!out.contains(PLAIN_KEY), "{name} {sink}: {out}");
                    assert!(!out.contains(&PLAIN_KEY[3..14]), "{name} {sink}: {out}");
                }
            }
            let marker = format!("[REDACTED:{name}]");
            assert_eq!(head.redact(PLAIN_KEY), marker, "the mask of a file secret");
        }
    }

    /// Same treatment as a `secrets.yaml` value: for both keys, every shape and every sink the
    /// output is byte for byte what a redactor built from a file secret of that name gives.
    #[test]
    fn env_key_is_treated_exactly_as_a_file_secret() {
        for key in [PLAIN_KEY, ODD_KEY] {
            let file = SecretRedactor::new(&file_of(&[("OPENAI_API_KEY", key)]));
            let head = redactor_with_env(&HashMap::new(), env_of(&[("OPENAI_API_KEY", key)]));
            assert_eq!(head.max_value_len(), file.max_value_len());
            for text in shapes(key) {
                for chunk in [1, 5, 4096] {
                    assert_eq!(
                        sinks(&head, &text, chunk),
                        sinks(&file, &text, chunk),
                        "{text}"
                    );
                }
                assert_eq!(
                    head.contains_secret_nul_aware(&text),
                    file.contains_secret_nul_aware(&text)
                );
            }
        }
    }

    /// Names that are not secrets, and names chela's list does not hold, add nothing.
    #[test]
    fn excluded_names_are_not_masked() {
        let env = env_of(&[
            ("ANTHROPIC_BASE_URL", "https://proxy.example.test/v1"),
            ("ANTHROPIC_MODEL", "some-model-name-2026"),
            ("ANTHROPIC_API_KEY_PATH", "/srv/keys/anthropic-key-file"),
            ("ANTHROPIC_TOKEN_DIR", "/srv/keys/token-directory"),
            ("CLAUDE_CONFIG_HOME", "/srv/claude-config-home"),
            ("OPENAI_BASE_URL", "https://openai.example.test/v1"),
            ("CHELA_HOME", "/srv/chela-home-directory"),
            ("MY_SERVICE_API_KEY", "not-in-the-shared-list-0123"),
            ("OPENAI_API_KEY_OLD", "a-name-that-only-starts-alike"),
            ("XOPENAI_API_KEY", "a-name-that-only-ends-alike-99"),
            ("HOME", "/home/someone-with-a-long-name"),
            ("PATH", "/usr/local/bin:/usr/bin:/bin"),
        ]);
        let text: String = env
            .iter()
            .map(|(_, value)| format!("{} ", value.to_string_lossy()))
            .collect();
        let head = redactor_with_env(&HashMap::new(), env);
        assert!(head.is_empty());
        assert_eq!(head.redact(&text), text);
    }

    /// An unset, empty, blank or short value adds nothing; 20 bytes is the floor, counted in
    /// bytes on the value trimmed as the provider reads it.
    #[test]
    fn unset_empty_and_short_values_add_nothing() {
        assert!(redactor_with_env(&HashMap::new(), no_env()).is_empty());
        const B19: &str = "1234567890123456789";
        let padded19 = format!("  {B19} \n");
        // 18 chars, 19 bytes.
        let wide19 = format!("\u{e9}{}", &B19[..17]);
        for value in [
            "", " ", "\n\t  ", "1234567", "12345678", B19, &padded19, &wide19,
        ] {
            assert!(value.trim().len() < 20);
            let head = redactor_with_env(&HashMap::new(), env_of(&[("OPENAI_API_KEY", value)]));
            assert!(head.is_empty(), "{value:?}");
        }
        const B20: &str = "12345678901234567890";
        let head = redactor_with_env(&HashMap::new(), env_of(&[("OPENAI_API_KEY", B20)]));
        assert_eq!(
            head.redact(&format!("a {B20} b {B19} c")),
            format!("a [REDACTED:OPENAI_API_KEY] b {B19} c")
        );
        // The floor counts bytes: 19 chars that are 20 bytes are registered.
        let wide20 = format!("\u{e9}{}", &B19[..18]);
        assert_eq!((wide20.chars().count(), wide20.len()), (19, 20));
        let wide = redactor_with_env(&HashMap::new(), env_of(&[("OPENAI_API_KEY", &wide20)]));
        assert_eq!(wide.redact(&wide20), "[REDACTED:OPENAI_API_KEY]");
        let padded = redactor_with_env(
            &HashMap::new(),
            env_of(&[("GLM_API_KEY", " \tabcd efgh-ijkl-mnopq\r\n")]),
        );
        assert_eq!(padded.max_value_len(), 20);
        assert_eq!(
            padded.redact("x abcd efgh-ijkl-mnopq y"),
            "x [REDACTED:GLM_API_KEY] y"
        );
    }

    /// A placeholder key for a local or proxy endpoint is an ordinary word and is not
    /// registered: the word stays in every sink and a text that holds it holds no secret.
    #[test]
    fn placeholder_keys_are_not_registered() {
        const WORDS: [&str; 8] = [
            "not-needed",
            "lm-studio",
            "password",
            "sk-no-key-required",
            "anything",
            "changeme",
            "placeholder",
            "dummy-key",
        ];
        assert_eq!("sk-no-key-required".len(), 18);
        let text = format!("that flag is {} here", WORDS.join(" for "));
        for word in WORDS {
            let env = INCLUDED.map(|name| (name, word));
            let head = redactor_with_env(&HashMap::new(), env_of(&env));
            assert!(head.is_empty(), "{word}");
            assert!(!head.contains_secret(&text), "{word}");
            for (sink, out) in sinks(&head, &text, 5) {
                assert!(out.contains(word), "{word} {sink}: {out}");
                assert!(!out.contains("[REDACTED:"), "{word} {sink}: {out}");
            }
        }
        // A file secret keeps its own rule: the same word in `secrets.yaml` is masked.
        let file = redactor_with_env(&file_of(&[("LOCAL_KEY", "lm-studio")]), no_env());
        assert_eq!(
            file.redact("for lm-studio users"),
            "for [REDACTED:LOCAL_KEY] users"
        );
    }

    /// Each secret ending counts on its own, under the prefix family and with a 20-byte value.
    #[test]
    fn each_secret_ending_is_registered() {
        for name in [
            "ANTHROPIC_X_API_KEY",
            "ANTHROPIC_X_TOKEN",
            "ANTHROPIC_X_SECRET",
            "ANTHROPIC_X_PASSWORD",
            "ANTHROPIC_PASSWORD",
        ] {
            let head = redactor_with_env(&HashMap::new(), env_of(&[(name, PLAIN_KEY)]));
            assert_eq!(head.redact(PLAIN_KEY), format!("[REDACTED:{name}]"));
        }
        for name in [
            "ANTHROPIC_X_PASSWORDS",
            "ANTHROPIC_PASSWORD_HINT",
            "ANTHROPIC_X_PASS",
        ] {
            let head = redactor_with_env(&HashMap::new(), env_of(&[(name, PLAIN_KEY)]));
            assert!(head.is_empty(), "{name}");
        }
    }

    /// A value or a name that is not UTF-8 does not panic and adds nothing.
    #[cfg(unix)]
    #[test]
    fn non_utf8_environment_does_not_panic() {
        use std::os::unix::ffi::OsStringExt;
        let bad = |bytes: &[u8]| OsString::from_vec(bytes.to_vec());
        let head = redactor_with_env(
            &HashMap::new(),
            vec![
                (
                    OsString::from("OPENAI_API_KEY"),
                    bad(b"abcdefghijkl\xff\xfemnopqrstuvwx"),
                ),
                (OsString::from("ANTHROPIC_API_KEY"), bad(&[0xff; 24])),
                (
                    bad(b"OPENAI_API_KEY\xff"),
                    OsString::from("a-fine-value-0123456789"),
                ),
                (
                    bad(b"\xffOPENAI_API_KEY"),
                    OsString::from("a-fine-value-4567890123"),
                ),
            ],
        );
        assert!(head.is_empty());
        let kept = redactor_with_env(
            &HashMap::new(),
            vec![
                (
                    OsString::from("OPENAI_API_KEY"),
                    bad(b"\xc3\x28-not-a-utf8-value-0123"),
                ),
                (
                    OsString::from("GLM_API_KEY"),
                    OsString::from("a-good-value-89abcdef"),
                ),
            ],
        );
        assert_eq!(
            kept.redact("a-good-value-89abcdef"),
            "[REDACTED:GLM_API_KEY]"
        );
    }

    /// A file secret is never lost to the environment: same name and another value keeps
    /// both masked, the file value under its own label; the same value is one entry.
    #[test]
    fn file_secrets_stay_and_a_name_clash_masks_both() {
        let file = file_of(&[
            ("OPENAI_API_KEY", "file-value-0123456789"),
            ("GH_TOKEN", "ghx"),
        ]);
        let head = redactor_with_env(
            &file,
            env_of(&[
                ("OPENAI_API_KEY", "env-value-abcdefghij"),
                ("ANTHROPIC_BASE_URL", "https://proxy.example.test"),
            ]),
        );
        assert_eq!(
            head.redact("file-value-0123456789 env-value-abcdefghij ghx https://proxy.example.test"),
            "[REDACTED:OPENAI_API_KEY] [REDACTED:env:OPENAI_API_KEY] [REDACTED:GH_TOKEN] https://proxy.example.test"
        );
        let same = redactor_with_env(
            &file,
            env_of(&[("OPENAI_API_KEY", "file-value-0123456789")]),
        );
        assert_eq!(
            same.redact("file-value-0123456789"),
            "[REDACTED:OPENAI_API_KEY]"
        );
        // One value under two names is one entry.
        let twice = redactor_with_env(
            &HashMap::new(),
            env_of(&[
                ("ANTHROPIC_API_KEY", "one-value-two-names-x"),
                ("ANTHROPIC_AUTH_TOKEN", "one-value-two-names-x"),
            ]),
        );
        assert_eq!(twice.max_value_len(), 21);
        assert!(twice
            .redact("one-value-two-names-x")
            .starts_with("[REDACTED:ANTHROPIC_A"));
        // A label is never taken twice: names that differ in case only, each with its value.
        let cased = redactor_with_env(
            &file_of(&[("GLM_API_KEY", "value-of-the-file-0")]),
            env_of(&[
                ("GLM_API_KEY", "value-of-the-env-no-1"),
                ("glm_api_key", "value-of-the-env-no-2"),
                ("Glm_Api_Key", "value-of-the-env-no-3"),
            ]),
        );
        let all =
            "value-of-the-file-0 value-of-the-env-no-1 value-of-the-env-no-2 value-of-the-env-no-3";
        let masked = cased.redact(all);
        assert!(!masked.contains("value-of"), "{masked}");
        assert!(
            masked.starts_with("[REDACTED:GLM_API_KEY] [REDACTED:env:"),
            "{masked}"
        );
        // Windows reads names without case; the name is compared and shown upper-cased.
        let lower = redactor_with_env(
            &HashMap::new(),
            env_of(&[("OpenAI_Api_Key", "mixed-case-name-0001")]),
        );
        assert_eq!(
            lower.redact("mixed-case-name-0001"),
            "[REDACTED:OPENAI_API_KEY]"
        );
    }

    /// Puts one variable back on drop, also when the test panics.
    struct VarGuard(&'static str, Option<OsString>);

    impl Drop for VarGuard {
        fn drop(&mut self) {
            match self.1.take() {
                Some(v) => std::env::set_var(self.0, v),
                None => std::env::remove_var(self.0),
            }
        }
    }

    /// The wiring: `load_secrets` reads the process environment on both of its return paths
    /// (no config at all, and a config), and the file's env vars for children are untouched.
    #[test]
    fn load_secrets_knows_the_environment_key_on_both_paths() {
        const KEY: &str = "wiring-key-5f1c9a7e3b2d";
        let _lock = crate::test_env_lock();
        let _xdg = XdgGuard(std::env::var_os("XDG_CONFIG_HOME"));
        let _key = VarGuard("GROK_SUB_TOKEN", std::env::var_os("GROK_SUB_TOKEN"));
        let _url = VarGuard("ANTHROPIC_BASE_URL", std::env::var_os("ANTHROPIC_BASE_URL"));
        let dir = temp_dir();
        std::env::set_var("XDG_CONFIG_HOME", dir.path().join("no-config-here"));
        std::env::set_var("GROK_SUB_TOKEN", KEY);
        std::env::set_var("ANTHROPIC_BASE_URL", "https://proxy.example.test/v1");
        let line = format!("provider: bad key <{KEY}> at https://proxy.example.test/v1");
        let want = "provider: bad key <[REDACTED:GROK_SUB_TOKEN]> at https://proxy.example.test/v1";

        let none = load_secrets(None).unwrap();
        assert!(none.env_vars.is_empty());
        assert_eq!(none.redactor.redact(&line), want);

        let env_file = write_file(dir.path(), ".env", "GH_TOKEN=ghp_abc123\n");
        let config = write_file(
            dir.path(),
            "secrets.json",
            &serde_json::json!({"sources": [{"path": env_file}], "secret_dirs": []}).to_string(),
        );
        let loaded = load_secrets(Some(&config)).unwrap();
        assert_eq!(loaded.env_vars, file_of(&[("GH_TOKEN", "ghp_abc123")]));
        assert_eq!(loaded.redactor.redact(&line), want);
        assert_eq!(loaded.redactor.redact("ghp_abc123"), "[REDACTED:GH_TOKEN]");

        std::env::remove_var("GROK_SUB_TOKEN");
        let unset = load_secrets(Some(&config)).unwrap();
        assert_eq!(unset.redactor.redact(&line), line);
    }

    // ---- SUPERSET check (security-superset.md): HEAD against main on generated inputs ----
    //
    // Main's redactor for a session is `SecretRedactor::new(file secrets)`; HEAD's is
    // `redactor_with_env(file secrets, env)`. The redactor itself is the same code, so both
    // are built here and every sink is compared.
    //
    // What holds, and is asserted: the exact-value sinks (`STRICT`) show no byte main masks
    // when no two known values overlap, and no sink shows the env key whole.
    //
    // What does not hold, and is counted and printed (it is what a second value in
    // `secrets.yaml` does on main too, since the redactor is not monotone in its values):
    // - `overlap`: the env key ends with the bytes a file secret starts with, and a text holds
    //   the two run together. The longer value is replaced first and the rest of the other
    //   one is left.
    // - `staged`: a sink with pattern stages masks, on main, a quote run that happens to hold
    //   another spelling of a file secret; with the env key replaced by its own marker the
    //   pattern stage reads another text and the run is shown.

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
        fn word(&mut self, len: usize) -> String {
            (0..len)
                .map(|_| b"abcdefghijklmnopqrstuvwxyz0123456789"[self.below(36)] as char)
                .collect()
        }
        fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
            items[self.below(items.len())]
        }
        /// Benign text of about `len` bytes: words, key-like names, breaks.
        fn filler(&mut self, len: usize) -> String {
            let mut out = String::new();
            while out.len() < len {
                let piece = self.pick(&[
                    "the",
                    "request",
                    "failed",
                    "api_key",
                    "token",
                    "secret",
                    "password:",
                    "key=",
                    "Authorization",
                    "bearer",
                    "status",
                    "429",
                    "\n",
                    "\n",
                    ". ",
                    "tokens used",
                    "x-api-key",
                    "secret_santa",
                    "token_count=",
                    "{\"a\":1}",
                    "\t",
                ]);
                out.push_str(piece);
                out.push(' ');
            }
            out.truncate(len);
            out
        }
    }

    const ODD_CHARS: [char; 12] = [
        '\u{200b}',
        '\u{200c}',
        '\u{200d}',
        '\u{202e}',
        '\u{2066}',
        '\u{ad}',
        '\0',
        '\u{e0041}',
        '\u{600}',
        '\u{605}',
        '\u{feff}',
        '\u{a0}',
    ];

    /// One occurrence of the credential `c` (with `other`, a second one) in a random shape.
    fn occurrence(rng: &mut Rng, c: &str, other: &str) -> String {
        let half = c.len() / 2;
        let (c1, c2) = c.split_at(half);
        let key = rng.pick(&[
            "api_key",
            "token",
            "x-api-key",
            "secret",
            "password",
            "a.b.token",
            "KEY",
        ]);
        match rng.below(40) {
            // Known credential shapes.
            0 => format!("Authorization: Bearer {c}"),
            1 => format!("x-api-key: {c}\r\n"),
            2 => format!("https://user:{c}@api.example.test/v1?{key}={c}&x=1"),
            3 => format!("OPENAI_API_KEY={c}"),
            4 => format!("export FOO_TOKEN=\"{c}\""),
            5 => format!("{{\"error\":{{\"message\":\"Incorrect API key provided: {c}.\"}},\"{key}\":\"{c}\"}}"),
            6 => format!("{{\"body\":\"{{\\\"{key}\\\":\\\"{c}\\\"}}\"}}"),
            // Escaped whitespace.
            7 => format!("{key}=\\ {c}\\ "),
            8 => format!("{key}:\\t{c}\\n"),
            9 => format!("{key}=%20{c}%20"),
            10 => format!("{key}:\u{a0}{c}\u{2003}{other}"),
            // Line folds and continuations.
            11 => format!("Authorization:\r\n Bearer {c}"),
            12 => format!("{key}={c1}\\\n{c2}"),
            13 => format!("{key}: >\n  {c1}\n  {c2}\n"),
            14 => format!("{c1}\n{c2}"),
            15 => format!("{key} = \"\"\"\n{c1}\\\n{c2}\"\"\""),
            // Chained keys.
            16 => format!("a.b.token={c} --x-token={c} --y-secret={other}"),
            17 => format!("{{\"a\":{{\"b\":{{\"token\":\"{c}\",\"secret\":\"{other}\"}}}}}}"),
            18 => format!("a:\n  b:\n    token: {c}\n    secret: {other}\n"),
            // Unterminated and mismatched quotes.
            19 => format!("{key}=\"{c}"),
            20 => format!("{key}='{c}"),
            21 => format!("`{c}"),
            22 => format!("{key}: \"{c}'"),
            // Mixed case, repeats, empty values.
            23 => c.to_uppercase(),
            24 => format!("{c}{c}"),
            25 => format!("{key}= {key}=\"\" {key}={c} {c} {c}"),
            // Odd characters next to and inside the value; NUL-interleaved; lossy bytes.
            26 => {
                let odd = ODD_CHARS[rng.below(ODD_CHARS.len())];
                format!("{odd}{c}{odd}")
            }
            27 => {
                let odd = ODD_CHARS[rng.below(ODD_CHARS.len())];
                let at = rng.below(c.len() + 1);
                format!("{key}={}{odd}{}", &c[..at], &c[at..])
            }
            28 => c.chars().flat_map(|ch| [ch, '\0']).collect(),
            29 => {
                let mut bytes = vec![0xff, 0xfe];
                bytes.extend(c1.bytes());
                bytes.extend([0xc3, 0x28, 0x80]);
                bytes.extend(c2.bytes());
                bytes.push(0xf0);
                String::from_utf8_lossy(&bytes).into_owned()
            }
            // Benign text that looks like a key name around it.
            30 => format!("token_count=4096 secret_santa {c} password_hint api_keys"),
            // Two known values side by side, both orders.
            31 => format!("{c}{other}"),
            32 => format!("{other}{c}"),
            33 => format!("{c}:{other}@host"),
            // Separated and encoded spellings.
            34 => c.chars().map(|ch| format!("{ch} ")).collect(),
            35 => c.chars().map(|ch| format!("{ch}-")).collect(),
            36 => c.bytes().map(|b| format!("%{b:02X}")).collect(),
            37 => format!("\"{key}\" : \"{c}\" , \"{key}\" : \"{other}"),
            38 => format!("<{c}>"),
            _ => c.to_string(),
        }
    }

    /// Which bytes of `canary` a text still shows: those inside a 4-byte window of it that
    /// occurs in `out`, or in `out` reduced to its lower-cased letters and digits (a spaced,
    /// split or upper-cased spelling). Each `[REDACTED:<label>]` counts as a break first, so
    /// the letters of a label are never read as shown bytes.
    fn shown(canary: &str, out: &str) -> Vec<bool> {
        let mut plain = String::new();
        let mut rest = out;
        while let Some(at) = rest.find("[REDACTED:") {
            plain.push_str(&rest[..at]);
            plain.push('|');
            let after = &rest[at..];
            rest = after.find(']').map_or("", |end| &after[end + 1..]);
        }
        plain.push_str(rest);
        let bare: String = plain
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '|')
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let mut shown = vec![false; canary.len()];
        for at in 0..canary.len().saturating_sub(3) {
            let window = &canary[at..at + 4];
            if plain.contains(window) || bare.contains(window) {
                shown[at..at + 4].fill(true);
            }
        }
        shown
    }

    /// The sinks that only replace exact values.
    const STRICT: [&str; 3] = ["redact", "json_value", "incomplete_guard"];

    #[derive(Default, Debug)]
    struct Counts {
        inputs: usize,
        overlap_inputs: usize,
        /// Bytes HEAD shows and main masks, all inputs; `overlap` and `staged` say where.
        leak: usize,
        overlap: Vec<String>,
        staged: Vec<String>,
        newly_masked: usize,
        env_key_shown_on_main: usize,
        env_key_shown_on_head: usize,
        env_key_whole_on_main: usize,
    }

    fn superset_run(seed: u64, cases: usize, counts: &mut Counts) {
        // `big` adds the sizes a debug build is too slow for (the report run uses them).
        let big = std::env::var_os("REDACT_SUPERSET_BIG").is_some();
        let caps: &[usize] = if big {
            &[64, 1024, 2000, 4096, 8192, 65536]
        } else {
            &[64, 1024, 2000]
        };
        let lens: &[usize] = if big {
            &[20, 21, 24, 40, 64, 96, 200, 900]
        } else {
            &[20, 21, 24, 40, 64, 96]
        };
        let mut rng = Rng(seed);
        for case in 0..cases {
            // The env key: a shape no scrubber knows, or one it knows; the 20-byte floor to very long.
            let len = lens[rng.below(lens.len())];
            let random = rng.word(len);
            let env_key = match rng.below(4) {
                0 => format!("sk-proj-{random}"),
                1 => format!("{}.{}", &random[..len / 2], &random[len / 2..]),
                _ => random.clone(),
            };
            // The file secret; one time in eight it starts with the tail of the env key, so
            // the two overlap in a text.
            let overlap = rng.below(8) == 0;
            let tail = 1 + rng.below(6);
            let file_len = 10 + rng.below(40);
            let file_random = rng.word(file_len);
            let file_secret = if overlap {
                format!("{}{file_random}", &random[len - tail..])
            } else {
                file_random.clone()
            };
            let pattern_random = rng.word(40);
            let pattern_key = format!(
                "{}{pattern_random}",
                rng.pick(&["sk-ant-api03-", "ghp_", "xoxb-", "AKIA", "glpat-"])
            );
            let file = if rng.below(4) == 0 {
                HashMap::new()
            } else {
                file_of(&[("FILE_SECRET", &file_secret)])
            };
            let name = INCLUDED[rng.below(INCLUDED.len())];
            let env = env_of(&[
                ("ANTHROPIC_BASE_URL", "https://proxy.example.test/v1"),
                (name, &env_key),
                ("CLAUDE_CONFIG_HOME", "/srv/claude-config-home"),
            ]);
            let main = SecretRedactor::new(&file);
            let head = redactor_with_env(&file, env);

            // The text: one to three occurrences in filler, or one placed across a cap.
            let all = [env_key.as_str(), file_secret.as_str(), pattern_key.as_str()];
            let mut text = String::new();
            if overlap && rng.below(2) == 0 {
                text = format!("{} {env_key}{}", rng.filler(20), &file_secret[tail..]);
            } else if rng.below(5) == 0 {
                let cap = caps[rng.below(caps.len())];
                let c = all[rng.below(2)];
                let inside = rng.below(c.len() + 1);
                let start = (cap + rng.below(7)).saturating_sub(3 + inside);
                let filler = rng.filler(start);
                text = format!("{filler}{c}{}", rng.filler(40));
            } else {
                for _ in 0..1 + rng.below(3) {
                    let c = all[[0, 0, 1, 2][rng.below(4)]];
                    let other = all[rng.below(3)];
                    let before = rng.below(60);
                    text.push_str(&rng.filler(before));
                    text.push_str(&occurrence(&mut rng, c, other));
                    text.push_str(rng.pick(&["\n", " ", "", "\t", "; ", "\r\n", "\","]));
                }
                let after = rng.below(60);
                text.push_str(&rng.filler(after));
            }
            let mut chunk = [1, 2, 3, 7, 16, 64, 1021, 4093, 4096, 4099][rng.below(10)];
            if text.len() > 1500 {
                chunk = chunk.max(1021);
            }

            counts.inputs += 1;
            counts.overlap_inputs += usize::from(overlap);
            assert!(
                !main.contains_secret_nul_aware(&text) || head.contains_secret_nul_aware(&text),
                "seed {seed:#x} case {case}: head lost a secret main finds"
            );
            let on_main = sinks(&main, &text, chunk);
            let on_head = sinks(&head, &text, chunk);
            for ((sink, main_out), (_, head_out)) in on_main.iter().zip(&on_head) {
                for canary in [&random, &file_random, &pattern_random] {
                    let (m, h) = (shown(canary, main_out), shown(canary, head_out));
                    let leak = m.iter().zip(&h).filter(|(m, h)| !**m && **h).count();
                    let known = format!("seed {seed} case {case} sink {sink}: {leak} bytes");
                    if leak > 0 && std::env::var_os("REDACT_SUPERSET_SHOW").is_some() {
                        println!(
                            "{known}\ntext: {text:?}\nmain: {main_out:?}\nhead: {head_out:?}\n"
                        );
                    }
                    if leak > 0 && overlap {
                        counts.overlap.push(known);
                    } else if leak > 0 && !STRICT.contains(sink) {
                        counts.staged.push(known);
                    } else {
                        assert_eq!(
                            leak, 0,
                            "{known} main masks are shown\ntext: {text:?}\nmain: {main_out:?}\nhead: {head_out:?}"
                        );
                    }
                    counts.leak += leak;
                    counts.newly_masked += m.iter().zip(&h).filter(|(m, h)| **m && !**h).count();
                }
                counts.env_key_shown_on_main +=
                    shown(&random, main_out).iter().filter(|s| **s).count();
                counts.env_key_shown_on_head +=
                    shown(&random, head_out).iter().filter(|s| **s).count();
                counts.env_key_whole_on_main += usize::from(main_out.contains(&env_key));
                assert!(
                    !head_out.contains(&env_key),
                    "seed {seed:#x} case {case} sink {sink}: the env key is whole on HEAD\n\
                     text: {text:?}\nhead: {head_out:?}"
                );
            }
        }
    }

    /// Own generator and seeds; `REDACT_SUPERSET_SEEDS=a,b,c`, `REDACT_SUPERSET_CASES=n` and
    /// `REDACT_SUPERSET_BIG=1` run others, `REDACT_SUPERSET_SHOW=1` prints each counted input.
    /// Prints the counts the report quotes.
    #[test]
    fn superset_of_main_on_generated_inputs() {
        let seeds: Vec<u64> = match std::env::var("REDACT_SUPERSET_SEEDS") {
            Ok(list) => list.split(',').map(|s| s.trim().parse().unwrap()).collect(),
            Err(_) => vec![541_008, 20_261_225],
        };
        let cases = std::env::var("REDACT_SUPERSET_CASES")
            .ok()
            .map_or(60, |n| n.parse().unwrap());
        let mut counts = Counts::default();
        for seed in &seeds {
            superset_run(*seed, cases, &mut counts);
        }
        println!("SUPERSET seeds {seeds:?} cases/seed {cases}: {counts:#?}");
        assert!(counts.newly_masked > 0 && counts.env_key_whole_on_main > 0);
    }
}
