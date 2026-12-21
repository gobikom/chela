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
            {
                Some(path) => path,
                None => {
                    return Ok(LoadedSecrets {
                        env_vars: HashMap::new(),
                        redactor: SecretRedactor::new(&HashMap::new()),
                        source_paths: Vec::new(),
                        secret_dirs: Vec::new(),
                        warnings: Vec::new(),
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
    let mut source_paths = Vec::new();
    let mut warnings = Vec::new();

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
                        validate_key_and_insert(
                            &key,
                            &value,
                            &source.override_reserved,
                            &mut env_vars,
                            &mut warnings,
                        )?;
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

    let redactor = SecretRedactor::new(&env_vars);

    Ok(LoadedSecrets {
        env_vars,
        redactor,
        source_paths,
        secret_dirs,
        warnings,
    })
}

fn validate_key_and_insert(
    key: &str,
    value: &str,
    override_reserved: &[String],
    env_vars: &mut HashMap<String, String>,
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
    env_vars.insert(key.to_string(), value.to_string());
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
    if (value.starts_with('"') && value.ends_with('"'))
        || (value.starts_with('\'') && value.ends_with('\''))
    {
        value = value[1..value.len() - 1].to_string();
    }
    Some((key.to_string(), value))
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
    let unquoted =
        if (s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')) {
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
            &mut warnings,
        );
        assert!(result.is_err());
    }

    #[test]
    fn empty_value_rejected() {
        let mut env_vars = HashMap::new();
        let mut warnings = Vec::new();
        let result = validate_key_and_insert("KEY", "", &[], &mut env_vars, &mut warnings);
        assert!(result.is_err());
    }

    #[test]
    fn nul_value_rejected() {
        let mut env_vars = HashMap::new();
        let mut warnings = Vec::new();
        let result = validate_key_and_insert("KEY", "has\0nul", &[], &mut env_vars, &mut warnings);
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
            assert!(result.redactor.is_empty());
        }
        assert_eq!(
            std::env::var_os("XDG_CONFIG_HOME"),
            before,
            "XDG_CONFIG_HOME leaked"
        );
    }
}
