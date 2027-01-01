use chela_kernel::config::{default_home, ChelaConfig, ConfigError};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const USAGE: &str = "Usage: chela mcp list [--json [--show-paths]] | add NAME [options] | remove NAME | check | enable NAME [--json] | disable NAME [--json] | test NAME [--json]\nadd file identity: --auth-token-file-id DEV:INO (with --auth-token-file) and --env-file-id DEV:INO (with --env-file), decimal st_dev:st_ino; every path component is opened without following symlinks and a non-regular file or an identity mismatch is refused (exit 2)";
type Failure = (u8, String);
/// The two messages `chela skills` maps to `config_locked` and `config_changed` (chela#45).
pub(crate) const LOCKED: &str = "config.json is locked";
pub(crate) const CHANGED: &str = "config.json changed during edit, nothing written";

fn usage(message: &str) -> Failure {
    (2, message.into())
}

fn cause(error: &io::Error) -> String {
    match error.raw_os_error() {
        Some(libc::ELOOP) => "symlink".into(),
        Some(errno) => format!("{:?} (os error {errno})", error.kind()),
        None => format!("{error}"),
    }
}

fn io_failure(op: &str, error: &io::Error) -> Failure {
    (3, format!("config.json: cannot {op}: {}", cause(error)))
}

fn before_rename(op: &str, error: &io::Error, backup: Option<&Path>) -> Failure {
    let (code, mut message) = io_failure(op, error);
    message.push_str(", nothing written");
    if let Some(path) = backup {
        message.push_str(&format!("; backup at {}", path.display()));
    }
    (code, message)
}

fn snapshot_failure((op, error): (&str, io::Error)) -> Failure {
    let message = match (op, error.raw_os_error()) {
        ("open", Some(libc::ELOOP)) => "config.json is a symlink; chela mcp does not follow it — edit the target or replace the link with a regular file".into(),
        ("type", _) => "config.json: not a regular file; use a regular file at this path".into(),
        _ => return io_failure(op, &error),
    };
    (3, message)
}

pub(super) fn run(args: &[String]) -> u8 {
    match run_command(args) {
        Ok(code) => code,
        Err((code, message)) => {
            chela_transport::feprintln!("chela mcp: {message}");
            code
        }
    }
}

fn run_command(args: &[String]) -> Result<u8, Failure> {
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["--help" | "-h"] => chela_transport::fprintln!("{USAGE}"),
        ["list", flags @ ..] => {
            let (as_json, show_paths) = parse_list(flags)?;
            list(&config_home()?, as_json, show_paths)?
        }
        ["enable" | "disable", name] | ["enable" | "disable", name, "--json"]
            if valid_name(name) =>
        {
            toggle(name, args[0] == "enable", args.len() == 3)?
        }
        ["test", name] | ["test", name, "--json"] if valid_name(name) => {
            return Ok(test_server(name, args.len() == 3));
        }
        ["check"] => {
            return check(&default_home().map_err(|_| usage("cannot resolve CHELA_HOME"))?)
        }
        ["remove", name] if valid_name(name) => edit(name, None, false)?,
        ["add", name, flags @ ..] if valid_name(name) => {
            let (entry, replace) = parse_add(flags)?;
            edit(name, Some(entry), replace)?;
        }
        ["add" | "remove", name, ..] if !valid_name(name) => {
            return Err(usage(
                "invalid server name (use 1–64 ASCII letters, digits, underscores or hyphens)",
            ))
        }
        _ => return Err(usage(USAGE)),
    }
    Ok(0)
}

pub(crate) fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn http_url(value: &str) -> Option<url::Url> {
    url::Url::parse(value)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https") && url.has_host())
}

fn parse_id(value: &str) -> Option<(u64, u64)> {
    let (dev, ino) = value.split_once(':')?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    (digits(dev) && digits(ino)).then_some(())?;
    Some((dev.parse().ok()?, ino.parse().ok()?))
}

fn parse_add(flags: &[&str]) -> Result<(Value, bool), Failure> {
    let mut entry = serde_json::Map::new();
    let (mut args, mut token_file, mut env_file, mut replace) = (Vec::new(), None, None, false);
    let (mut token_id, mut env_id) = (None, None);
    let mut iter = flags.iter().copied().enumerate();
    while let Some((index, flag)) = iter.next() {
        let (key, expected) = match flag {
            "--command" => ("command", "non-empty command"),
            "--url" => ("url", "http(s) URL"),
            "--auth-token-file" => ("auth_token", "non-empty file path"),
            "--env-file" => ("env", "non-empty file path"),
            "--auth-token-file-id" | "--env-file-id" => ("", "<dev>:<ino> in decimal"),
            "--arg" => ("args", "argument string"),
            "--autoload" => ("autoload", "true or false"),
            "--timeout-secs" => ("timeout_secs", "integer 1..=86400"),
            "--replace" if !replace => {
                replace = true;
                continue;
            }
            "--replace" => return Err(usage("--replace given more than once")),
            _ => return Err(usage(&format!("unknown option (argument {})", index + 1))),
        };
        if entry.contains_key(key)
            || (flag == "--auth-token-file" && token_file.is_some())
            || (flag == "--env-file" && env_file.is_some())
            || (flag == "--auth-token-file-id" && token_id.is_some())
            || (flag == "--env-file-id" && env_id.is_some())
        {
            return Err(usage(&format!("{flag} given more than once")));
        }
        let invalid = || usage(&format!("invalid value for {flag}: expected {expected}"));
        let (_, value) = iter.next().ok_or_else(invalid)?;
        if matches!(flag, "--command" | "--url" | "--auth-token-file") && value.starts_with('-') {
            return Err(invalid());
        }
        let value = match flag {
            "--auth-token-file" if !value.is_empty() => {
                token_file = Some(Path::new(value));
                continue;
            }
            "--env-file" if !value.is_empty() && !value.starts_with('-') => {
                env_file = Some(Path::new(value));
                continue;
            }
            "--auth-token-file-id" | "--env-file-id" => {
                let id = Some(parse_id(value).ok_or_else(invalid)?);
                *if flag == "--env-file-id" {
                    &mut env_id
                } else {
                    &mut token_id
                } = id;
                continue;
            }
            "--command" if !value.is_empty() => json!(value),
            "--url" if http_url(value).is_some() => json!(value),
            "--arg" => {
                args.push(value);
                continue;
            }
            "--autoload" if matches!(value, "true" | "false") => json!(value == "true"),
            "--timeout-secs" => json!(value
                .parse::<u64>()
                .ok()
                .filter(|n| (1..=86400).contains(n))
                .ok_or_else(invalid)?),
            _ => return Err(invalid()),
        };
        entry.insert(key.into(), value);
    }
    let stdio = entry.contains_key("command");
    if stdio == entry.contains_key("url") || (!stdio && !args.is_empty()) {
        return Err(usage("choose --command with optional --arg, or --url"));
    }
    if token_file.is_some() && (stdio || !entry.contains_key("url")) {
        return Err(usage(
            "--auth-token-file requires --url and cannot be used with --command",
        ));
    }
    for (id, file, flag) in [
        (token_id, token_file, "--auth-token-file-id"),
        (env_id, env_file, "--env-file-id"),
    ] {
        if id.is_some() && file.is_none() {
            return Err(usage(&format!("{flag} requires its matching file flag")));
        }
    }
    if !args.is_empty() {
        entry.insert("args".into(), json!(args));
    }
    if let Some(path) = token_file {
        entry.insert("auth_token".into(), json!(read_token(path, token_id)?));
    }
    if let Some(path) = env_file {
        entry.insert("env".into(), Value::Object(read_env(path, env_id)?));
    }
    Ok((Value::Object(entry), replace))
}

fn read_env(
    path: &Path,
    id: Option<(u64, u64)>,
) -> Result<serde_json::Map<String, Value>, Failure> {
    let unreadable = |_| (1, "error: cannot read --env-file".into());
    let mut file = open_checked(path, id).map_err(|e| match e {
        OpenError::Refused(why) => usage(&format!("--env-file: {why}")),
        OpenError::Io(e) if id.is_some() => usage(&format!(
            "--env-file {}: {}",
            path.display(),
            match e.kind() {
                io::ErrorKind::NotFound => "not found".to_string(),
                io::ErrorKind::PermissionDenied => "permission denied".to_string(),
                _ => format!("cannot read: {}", cause(&e)),
            }
        )),
        OpenError::Io(e) => unreadable(e),
    })?;
    if !file.metadata().map_err(unreadable)?.is_file() {
        return Err(unreadable(io::Error::other("not a regular file")));
    }
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(unreadable)?;
    let mut env = serde_json::Map::new();
    for (index, line) in text.split('\n').enumerate() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let invalid = || (1, format!("error: invalid --env-file line {}", index + 1));
        let line = line.strip_suffix('\r').unwrap_or(line);
        let (key, value) = line.split_once('=').ok_or_else(invalid)?;
        if !env_key(key) || value.contains('\0') || env.contains_key(key) {
            return Err(invalid());
        }
        env.insert(key.into(), json!(value));
    }
    Ok(env)
}

fn env_key(key: &str) -> bool {
    key.len() <= 64
        && key
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn config_home() -> Result<PathBuf, Failure> {
    default_home().map_err(|_| usage("cannot resolve CHELA_HOME"))
}

fn read_token(path: &Path, id: Option<(u64, u64)>) -> Result<String, Failure> {
    const LIMIT: u64 = 8192;
    let reject = |reason: &str| usage(&format!("--auth-token-file {}: {reason}", path.display()));
    let failed = |error: io::Error| match (error.raw_os_error(), error.kind()) {
        (Some(libc::ELOOP), _) => reject("symlink (not followed)"),
        (_, io::ErrorKind::NotFound) => reject("not found"),
        (_, io::ErrorKind::PermissionDenied) => reject("permission denied"),
        _ => reject(&format!("cannot read: {}", cause(&error))),
    };
    let file = open_checked(path, id).map_err(|e| match e {
        OpenError::Refused(why) => reject(why),
        OpenError::Io(e) => failed(e),
    })?;
    let meta = file.metadata().map_err(failed)?;
    if !meta.is_file() {
        return Err(reject("not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    if bytes.len() as u64 > LIMIT {
        return Err(reject("larger than 8 KiB"));
    }
    let mut token = String::from_utf8(bytes).map_err(|_| reject("not UTF-8"))?;
    while token.ends_with('\n') {
        token.pop();
        if token.ends_with('\r') {
            token.pop();
        }
    }
    if token.is_empty() {
        return Err(reject("empty"));
    }
    Ok(token)
}

enum OpenError {
    Refused(&'static str),
    Io(io::Error),
}

/// With an expected `dev:ino`, opens `path` so the check holds for the bytes read: every
/// component is opened relative to the previous descriptor with `O_NOFOLLOW` (no symlink
/// anywhere in the path), then fstat on that same descriptor must be a regular file with
/// the expected identity. Without one, behaves as `open_read`.
fn open_checked(path: &Path, id: Option<(u64, u64)>) -> Result<File, OpenError> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let Some((dev, ino)) = id else {
        return open_read(path).map_err(OpenError::Io);
    };
    // `components()` would silently drop a trailing `/` or `/.`; a file path has neither.
    let bytes = path.as_os_str().as_bytes();
    if bytes.ends_with(b"/") || bytes.ends_with(b"/.") || bytes == b"." {
        return Err(OpenError::Refused(
            "path must name a file, not end in / or /.",
        ));
    }
    let mut current =
        open_read(Path::new(if path.is_absolute() { "/" } else { "." })).map_err(OpenError::Io)?;
    let names: Vec<_> = path.components().collect();
    for (index, part) in names.iter().enumerate() {
        let name = match part {
            std::path::Component::Normal(name) => name,
            std::path::Component::RootDir | std::path::Component::CurDir => continue,
            _ => return Err(OpenError::Refused("path must not contain ..")),
        };
        let name = std::ffi::CString::new(name.as_bytes())
            .map_err(|_| OpenError::Refused("path contains NUL"))?;
        let last = index + 1 == names.len();
        let mut flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
        if last {
            flags |= libc::O_NOCTTY;
        }
        if !last {
            flags |= libc::O_DIRECTORY;
        }
        // SAFETY: `current` is a live descriptor and `name` a NUL-terminated C string; a
        // non-negative result is a new descriptor this function owns.
        let fd = unsafe { libc::openat(current.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            let error = io::Error::last_os_error();
            let errno = error.raw_os_error();
            // O_DIRECTORY|O_NOFOLLOW reports a symlink as ENOTDIR on some kernels: look.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: `st` is a valid out-parameter; AT_SYMLINK_NOFOLLOW inspects the link itself.
            let is_link = unsafe {
                libc::fstatat(
                    current.as_raw_fd(),
                    name.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } == 0
                && st.st_mode & libc::S_IFMT == libc::S_IFLNK;
            return Err(if errno == Some(libc::ELOOP) || is_link {
                OpenError::Refused("symlink in path (not followed)")
            } else if last && matches!(errno, Some(libc::ENXIO | libc::EOPNOTSUPP)) {
                OpenError::Refused("not a regular file")
            } else {
                OpenError::Io(error)
            });
        }
        // SAFETY: `fd` was just returned by openat and is owned by nothing else.
        current = unsafe { File::from_raw_fd(fd) };
    }
    let meta = current.metadata().map_err(OpenError::Io)?;
    if !meta.is_file() {
        return Err(OpenError::Refused("not a regular file"));
    }
    if (meta.dev(), meta.ino()) != (dev, ino) {
        return Err(OpenError::Refused("file identity mismatch"));
    }
    Ok(current)
}

fn open_read(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

fn parse_config(bytes: &[u8]) -> Result<Value, Failure> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(json!({}));
    }
    serde_json::from_slice(bytes).map_err(|error| {
        usage(&format!(
            "config.json: invalid JSON at line {}, column {}",
            error.line(),
            error.column()
        ))
    })
}

fn validate(home: &Path, value: &Value) -> Result<ChelaConfig, Failure> {
    let mut config = ChelaConfig::defaults_in(home);
    // Never render the loader's free-form messages, which may contain values.
    config
        .apply_file(value, &home.join("config.json"))
        .map_err(|error| {
            let detail = match error {
                ConfigError::Io(_) => "I/O error".into(),
                ConfigError::Parse { .. } => "invalid document".into(),
                ConfigError::Field { key, .. } => format!("invalid field {key}"),
                ConfigError::McpField(server, field, _) => {
                    let server = if valid_name(&server) {
                        &server
                    } else {
                        "<server>"
                    };
                    match field {
                        Some(field) => format!("invalid field mcp_servers.{server}.{field}"),
                        None => format!("invalid field mcp_servers.{server}"),
                    }
                }
            };
            usage(&format!("config.json: rejected by loader: {detail}"))
        })?;
    Ok(config)
}

pub(crate) fn read_config(home: &Path) -> Result<ChelaConfig, Failure> {
    let snapshot = snapshot(&home.join("config.json")).map_err(snapshot_failure)?;
    let bytes = snapshot.as_ref().map_or(&[][..], |s| s.bytes.as_slice());
    validate(home, &parse_config(bytes)?)
}

fn check(home: &Path) -> Result<u8, Failure> {
    let config = read_config(home)?;
    let mut entries: Vec<_> = config.mcp_servers().iter().collect();
    entries.sort_unstable_by_key(|(name, _)| *name);
    if entries.is_empty() {
        println!("no MCP servers configured");
    }
    let mut failed = false;
    for (name, entry) in entries {
        let name = if valid_name(name) { name } else { "<server>" };
        let result = match entry.command.as_deref() {
            Some(command) => check_command(command),
            None if entry.url.as_deref().and_then(http_url).is_some() => Ok(()),
            None => Err("url is not http(s)".into()),
        };
        match result {
            Ok(()) => chela_transport::fprintln!("{name}: ok"),
            Err(reason) => {
                chela_transport::fprintln!("{name}: error: {reason}");
                failed = true;
            }
        }
    }
    Ok(u8::from(failed))
}

fn check_command(command: &str) -> Result<(), String> {
    fn executable(path: &Path) -> io::Result<bool> {
        let meta = fs::metadata(path)?;
        if !meta.is_file() || meta.mode() & 0o111 == 0 {
            return Ok(false);
        }
        let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        // SAFETY: path is a live, NUL-terminated C string. This checks access without executing it.
        if unsafe { libc::access(path.as_ptr(), libc::X_OK) } == 0 {
            Ok(true)
        } else {
            Err(io::Error::last_os_error())
        }
    }
    let path = Path::new(command);
    let diagnostic = |error: io::Error| format!("cannot check command: {}", cause(&error));
    if path.is_absolute() {
        return match executable(path) {
            Ok(true) => Ok(()),
            Ok(false) => Err("command is not a regular executable file".into()),
            Err(error) => Err(diagnostic(error)),
        };
    }
    if command.is_empty() || command.contains('/') {
        return Err("command must be an absolute path or a name on PATH".into());
    }
    let paths = std::env::var_os("PATH").ok_or("PATH is not set")?;
    let mut error = None;
    for dir in std::env::split_paths(&paths) {
        match executable(&dir.join(path)) {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            Err(e) => {
                error.get_or_insert(e);
            }
        }
    }
    Err(error.map_or_else(
        || "command is not a regular executable file on PATH".into(),
        diagnostic,
    ))
}

fn parse_list(flags: &[&str]) -> Result<(bool, bool), Failure> {
    let (mut as_json, mut show_paths) = (false, false);
    for flag in flags {
        let seen = match *flag {
            "--json" => &mut as_json,
            "--show-paths" => &mut show_paths,
            _ => return Err(usage(USAGE)),
        };
        if std::mem::replace(seen, true) {
            return Err(usage(&format!("{flag} given more than once")));
        }
    }
    if show_paths && !as_json {
        return Err(usage("--show-paths requires --json"));
    }
    Ok((as_json, show_paths))
}

#[derive(Serialize)]
struct ListRow<'a> {
    name: Option<&'a str>,
    valid: bool,
    transport: &'static str,
    target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    command: Option<&'a str>,
    enabled: bool,
    auth_token: bool,
    env_keys: Vec<&'a str>,
    invalid_env_keys: usize,
    timeout_secs: Option<u64>,
    #[serde(skip)]
    arg_count: usize,
}

fn list(home: &Path, as_json: bool, show_paths: bool) -> Result<(), Failure> {
    let config = read_config(home)?;
    let mut entries: Vec<_> = config.mcp_servers().iter().collect();
    entries.sort_unstable_by_key(|(name, _)| *name);
    let rows = entries.into_iter().map(|(name, entry)| {
        let (transport, target) = if let Some(command) = &entry.command {
            let target = Path::new(command)
                .file_name()
                .and_then(|name| name.to_str())
                .filter(|name| {
                    (1..=64).contains(&name.len())
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
                })
                .map(str::to_owned);
            ("stdio", target)
        } else {
            (
                "http",
                entry
                    .url
                    .as_deref()
                    .and_then(http_url)
                    .map(|url| url.origin().ascii_serialization()),
            )
        };
        let mut env_keys: Vec<_> = entry
            .env
            .keys()
            .map(String::as_str)
            .filter(|key| env_key(key))
            .collect();
        env_keys.sort_unstable();
        ListRow {
            name: valid_name(name).then_some(name.as_str()),
            valid: valid_name(name),
            transport,
            target,
            command: entry.command.as_deref().filter(|_| show_paths),
            enabled: entry.autoload,
            auth_token: entry.auth_token.is_some(),
            invalid_env_keys: entry.env.len() - env_keys.len(),
            env_keys,
            timeout_secs: entry.timeout_secs,
            arg_count: entry.args.len(),
        }
    });
    if as_json {
        chela_transport::fprintln!("{}", json!({"servers": rows.collect::<Vec<_>>() }));
    } else {
        let mut rows = rows.peekable();
        if rows.peek().is_none() {
            println!("no MCP servers configured");
        }
        for row in rows {
            let name = row.name.unwrap_or("<server>");
            let transport = row.transport;
            let target = row.target.as_deref().unwrap_or(if transport == "stdio" {
                "<command>"
            } else {
                "<invalid URL>"
            });
            if transport == "http" && row.target.is_none() {
                chela_transport::feprintln!(
                    "warning: server {name}: url is not http(s); review its config.json entry"
                );
            }
            let args = if transport == "stdio" {
                format!(" args={}", row.arg_count)
            } else {
                String::new()
            };
            let timeout = row
                .timeout_secs
                .map_or_else(|| "default".into(), |n| n.to_string());
            let token = if row.auth_token {
                " auth_token=set"
            } else {
                ""
            };
            let env = if row.env_keys.is_empty() && row.invalid_env_keys == 0 {
                String::new()
            } else {
                format!(" env=[{}]", row.env_keys.join(","))
            };
            let invalid = if row.invalid_env_keys == 0 {
                String::new()
            } else {
                format!(" (+{} invalid)", row.invalid_env_keys)
            };
            chela_transport::fprintln!("{name} {transport} {target}{args} autoload={} timeout_secs={timeout}{token}{env}{invalid}", row.enabled);
        }
    }
    Ok(())
}

/// chela#372: a SIGTERM, SIGINT or SIGHUP during `mcp test` must not leave the connector's
/// process group running. The three are blocked here, before the probe starts any thread
/// (every later thread inherits the mask, and a child's mask is cleared at spawn), and one
/// thread takes them with `sigwait`: it sweeps every tracked group (TERM, a grace, KILL) and
/// leaves with the shell's `128 + signal` status. The sweep (`chela_rpc::sweep_for_exit`)
/// first takes the lock the server spawn holds until its group is registered, so a signal
/// between spawn and registration still reaches the connector. The exit status is decided by
/// `EXIT_GATE`: the signal thread holds it from before the sweep to `_exit`, and `test_server`
/// takes it before it reports, so a probe that failed because the sweep killed its connector
/// waits for the `128 + signal` exit instead of racing it with its own status. A signal that
/// comes after `test_server` took the gate stays blocked and the probe's own result is the
/// status. If the mask cannot be set or the thread cannot start, the mask is restored and the
/// probe does not run.
fn sweep_on_signal() -> Result<(), String> {
    watch_signals(|waiter| {
        std::thread::Builder::new()
            .name("mcp-test-signals".into())
            .spawn(waiter)
            .map(drop)
    })
}

fn watch_signals(
    spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> io::Result<()>,
) -> Result<(), String> {
    // SAFETY: plain libc signal-set calls on local sets; the mask is changed before the
    // thread below exists, so it is inherited by it and by every thread started later.
    let (set, old, rc) = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        let mut old: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            libc::sigaddset(&mut set, sig);
        }
        let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old);
        (set, old, rc)
    };
    if rc != 0 {
        return Err(format!(
            "cannot block signals: {}",
            io::Error::from_raw_os_error(rc)
        ));
    }
    let waiter = Box::new(move || {
        let mut sig = 0;
        // SAFETY: `set` is the blocked set above; `sigwait` only reads it.
        while match unsafe { libc::sigwait(&set, &mut sig) } {
            0 => false,
            libc::EINTR => true,
            _ => return,
        } {}
        let _gate = EXIT_GATE.lock();
        let (failures, _spawn_gate) = chela_rpc::sweep_for_exit(SIGNAL_GRACE);
        chela_policy::process_registry::report_sweep_failures(&failures);
        // SAFETY: leaves at once, after the sweep, without running destructors.
        unsafe { libc::_exit(128 + sig) }
    });
    spawn(waiter).map_err(|error| {
        // SAFETY: restores the mask saved above on this thread.
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &old, std::ptr::null_mut()) };
        format!("cannot start the signal thread: {error}")
    })
}

const SIGNAL_GRACE: Duration = Duration::from_secs(2);
static EXIT_GATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn test_server(name: &str, as_json: bool) -> u8 {
    let start = Instant::now();
    let result = match sweep_on_signal() {
        // Without a working shutdown path the connector is not started.
        Err(why) => {
            chela_transport::feprintln!("mcp test: {why}; the server was not started");
            Err("signal_setup_failed")
        }
        Ok(()) => probe(name),
    };
    // Held until the process exits; blocks for good if the signal thread got it first.
    std::mem::forget(EXIT_GATE.lock());
    let status = result.as_ref().map_or_else(|status| *status, |_| "ok");
    let tool_count = result.ok();
    let elapsed_ms = start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
    if as_json {
        chela_transport::fprintln!(
            "{}",
            json!({"name": name, "status": status, "tool_count": tool_count, "elapsed_ms": elapsed_ms})
        );
    } else if let Some(count) = tool_count {
        chela_transport::fprintln!("{name}: ok ({count} tools)");
    } else {
        chela_transport::fprintln!("{name}: {status}");
    }
    u8::from(tool_count.is_none())
}

fn probe(name: &str) -> Result<usize, &'static str> {
    use chela_rpc::{McpClient, McpDiagnostics, McpError};
    let config = config_home()
        .and_then(|home| read_config(&home))
        .map_err(|_| "invalid_config")?;
    let entry = config.mcp_servers().get(name).ok_or("not_found")?;
    if entry
        .url
        .as_deref()
        .is_some_and(|url| http_url(url).is_none())
        || entry.command.as_deref().is_some_and(str::is_empty)
    {
        return Err("invalid_config");
    }
    let timeout_secs = entry.timeout_secs.unwrap_or(10).min(30);
    let mut config = super::mcp_server_config(entry, false);
    config.timeout_secs = Some(timeout_secs);
    let runtime = tokio::runtime::Runtime::new().map_err(|_| "io_error")?;
    runtime.block_on(async {
        let budget = Duration::from_secs(timeout_secs);
        let mut client = tokio::time::timeout(
            budget,
            McpClient::connect_with(name, &config, McpDiagnostics::Silent),
        )
        .await
        .map_err(|_| "timeout")?
        .map_err(|err| match err {
            McpError::Spawn(_) => "spawn_failed",
            McpError::Timeout => "timeout",
            McpError::Io(_) => "io_error",
            McpError::Protocol(_) | McpError::ToolCall(_) | McpError::ToolName(_) => {
                "protocol_error"
            }
        })?;
        let count = client.tools().len();
        let _ = tokio::time::timeout(Duration::from_secs(1), client.shutdown()).await;
        Ok(count)
    })
}

struct Snapshot {
    bytes: Vec<u8>,
    stamp: (u64, i64, i64, u64, u64, u32, [u8; 32]),
}

fn snapshot(path: &Path) -> Result<Option<Snapshot>, (&'static str, io::Error)> {
    let mut file = match open_read(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(("open", error)),
    };
    let meta = file.metadata().map_err(|e| ("stat", e))?;
    if !meta.is_file() {
        return Err(("type", io::Error::other("not a regular file")));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|e| ("read", e))?;
    let stamp = (
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.dev(),
        meta.ino(),
        meta.mode() & 0o777,
        Sha256::digest(&bytes).into(),
    );
    Ok(Some(Snapshot { bytes, stamp }))
}

enum Edit {
    Add(Value, bool),
    Remove,
    Toggle(bool),
}

fn toggle(name: &str, enabled: bool, as_json: bool) -> Result<(), Failure> {
    let changed = edit_in(&config_home()?, name, Edit::Toggle(enabled), || {})?;
    if as_json {
        chela_transport::fprintln!(
            "{}",
            json!({"name": name, "enabled": enabled, "changed": changed})
        );
    } else {
        chela_transport::fprintln!("{} {name}", if enabled { "enabled" } else { "disabled" });
    }
    Ok(())
}

fn edit(name: &str, entry: Option<Value>, replace: bool) -> Result<(), Failure> {
    let home = config_home()?;
    let env_import = matches!(&entry, Some(entry) if entry.get("env").is_some());
    edit_in(
        &home,
        name,
        entry.map_or(Edit::Remove, |entry| Edit::Add(entry, replace)),
        || {},
    )?;
    if env_import {
        chela_transport::fprintln!("added {name}");
    } else {
        println!("applies to sessions started after this change; running sessions are unaffected");
    }
    Ok(())
}

fn edit_in(
    home: &Path,
    name: &str,
    action: Edit,
    before_compare: impl FnOnce(),
) -> Result<bool, Failure> {
    let unknown = || (1, "error: unknown server".into());
    let add = matches!(action, Edit::Add(..));
    let unchanged = |op, e: io::Error| before_rename(op, &e, None);
    if !add
        && !home
            .try_exists()
            .map_err(|e| unchanged("stat config directory", e))?
    {
        return Err(if matches!(action, Edit::Toggle(_)) {
            unknown()
        } else {
            usage("server does not exist")
        });
    }
    edit_config_hooked(home, add, before_compare, |object| {
        let servers = object
            .entry("mcp_servers")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| usage("mcp_servers must be an object"))?;
        match action {
            Edit::Add(entry, replace) => {
                if !replace && servers.contains_key(name) {
                    return Err(usage("server already exists; pass --replace"));
                }
                servers.insert(name.into(), entry);
            }
            Edit::Remove => {
                if servers.remove(name).is_none() {
                    return Err(usage("server does not exist"));
                }
            }
            Edit::Toggle(enabled) => {
                let entry = servers.get_mut(name).ok_or_else(unknown)?;
                let entry = entry
                    .as_object_mut()
                    .ok_or_else(|| (1, "error: invalid server config".into()))?;
                let current = match entry.get("autoload") {
                    None | Some(Value::Null) => true,
                    Some(Value::Bool(state)) => *state,
                    Some(_) => return Err((1, "error: invalid server config".into())),
                };
                if current == enabled {
                    return Ok(false);
                }
                entry.insert("autoload".into(), json!(enabled));
            }
        }
        Ok(true)
    })
}

/// chela#45: the shared config.json editor (lock, snapshot, re-check, backup, atomic write,
/// directory sync). `mutate` edits the top-level object and returns whether it changed
/// anything; an unchanged result is validated and written nowhere. Creates `home` if missing.
pub(crate) fn edit_config(
    home: &Path,
    mutate: impl FnOnce(&mut serde_json::Map<String, Value>) -> Result<bool, Failure>,
) -> Result<bool, Failure> {
    edit_config_hooked(home, true, || {}, mutate)
}

pub(crate) fn edit_config_hooked(
    home: &Path,
    create_home: bool,
    before_compare: impl FnOnce(),
    mutate: impl FnOnce(&mut serde_json::Map<String, Value>) -> Result<bool, Failure>,
) -> Result<bool, Failure> {
    let unchanged = |op, e: io::Error| before_rename(op, &e, None);
    if create_home {
        fs::create_dir_all(home).map_err(|e| unchanged("create config directory", e))?;
    }
    let lock = lock_config(home)?;
    edit_config_locked(home, &lock, before_compare, mutate)
}

/// The caller holds `lock_config` across this edit and any dependent publication.
pub(crate) fn edit_config_locked(
    home: &Path,
    _lock: &File,
    before_compare: impl FnOnce(),
    mutate: impl FnOnce(&mut serde_json::Map<String, Value>) -> Result<bool, Failure>,
) -> Result<bool, Failure> {
    let unchanged = |op, e: io::Error| before_rename(op, &e, None);
    let path = home.join("config.json");
    let old = snapshot(&path).map_err(snapshot_failure)?;
    let mut value = parse_config(old.as_ref().map_or(&[], |s| s.bytes.as_slice()))?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| usage("config.json must be an object"))?;
    if !mutate(object)? {
        validate(home, &value)?;
        return Ok(false);
    }
    validate(home, &value)?;
    let backup = old
        .as_ref()
        .map(|s| backup(home, &s.bytes))
        .transpose()
        .map_err(|e| unchanged("write backup", e))?;
    let failed = |op, e: io::Error| before_rename(op, &e, backup.as_deref());
    let mut temp =
        tempfile::NamedTempFile::new_in(home).map_err(|e| failed("create temporary file", e))?;
    serde_json::to_writer_pretty(&mut temp, &value)
        .map_err(|e| failed("write temporary file", e.into()))?;
    temp.write_all(b"\n")
        .map_err(|e| failed("write temporary file", e))?;
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(
            old.as_ref().map_or(0o600, |s| s.stamp.5),
        ))
        .map_err(|e| failed("set temporary file permissions", e))?;
    temp.as_file()
        .sync_all()
        .map_err(|e| failed("sync temporary file", e))?;
    before_compare();
    let now = snapshot(&path).map_err(|(_, e)| failed("re-verify before commit", e))?;
    if now.map(|s| s.stamp) != old.map(|s| s.stamp) {
        return Err((3, CHANGED.into()));
    }
    temp.persist(path)
        .map_err(|e| failed("rename temporary file", e.error))?;
    sync_directory(File::open(home).and_then(|dir| dir.sync_all()))?;
    Ok(true)
}

fn sync_directory(result: io::Result<()>) -> Result<(), Failure> {
    result.map_err(|e| {
        (
            3,
            format!(
                "config.json updated, but directory sync failed: {}",
                cause(&e)
            ),
        )
    })
}

pub(crate) fn lock_config(home: &Path) -> Result<File, Failure> {
    let path = home.join(".config.json.lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| io_failure("open .config.json.lock", &e))?;
    if !file
        .metadata()
        .map_err(|e| io_failure("stat .config.json.lock", &e))?
        .is_file()
    {
        return Err((3, "config.json lock is not a regular file".into()));
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err((3, LOCKED.into()));
                }
                std::thread::sleep(left.min(Duration::from_millis(25)));
            }
            Err(std::fs::TryLockError::Error(error)) => {
                return Err(io_failure("lock .config.json.lock", &error))
            }
        }
    }
}

fn backup(home: &Path, bytes: &[u8]) -> io::Result<PathBuf> {
    let now = time::OffsetDateTime::now_utc();
    let stamp = format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    for index in 0.. {
        let suffix = if index == 0 {
            String::new()
        } else {
            format!("-{index}")
        };
        let path: PathBuf = home.join(format!("config.json.bak-{stamp}{suffix}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(mut file) => {
                if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
                    if let Err(cleanup) = fs::remove_file(&path) {
                        chela_transport::feprintln!(
                            "chela mcp: cannot remove incomplete backup {}: {}",
                            path.display(),
                            cause(&cleanup)
                        );
                    }
                    return Err(error);
                }
                return Ok(path);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    unreachable!()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// chela#372: when the signal thread cannot start, the mask goes back to what it was and
    /// the caller gets an error (it then does not start the server). Runs on its own thread,
    /// so the harness thread's mask is never touched.
    #[test]
    fn signal_watch_that_cannot_start_restores_the_mask() {
        fn term_blocked() -> bool {
            // SAFETY: reads this thread's signal mask into a local set.
            unsafe {
                let mut now: libc::sigset_t = std::mem::zeroed();
                libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut now);
                libc::sigismember(&now, libc::SIGTERM) == 1
            }
        }
        std::thread::spawn(|| {
            assert!(!term_blocked());
            let error = watch_signals(|_| Err(io::Error::other("no thread"))).unwrap_err();
            assert!(error.contains("cannot start the signal thread"), "{error}");
            assert!(!term_blocked(), "the signal mask was left changed");
        })
        .join()
        .unwrap();
    }

    #[test]
    fn reverify_diagnostics_preserve_external_changes() {
        let changed = "config.json changed during edit, nothing written";
        let cases = [(0, changed), (1, "symlink"), (2, "not a regular file")];
        for (swap, reason) in cases {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path();
            let path = home.join("config.json");
            let external = b"{\"other\":42}";
            fs::write(&path, b"{}").unwrap();
            let swap_file = || {
                fs::remove_file(&path).unwrap();
                match swap {
                    0 => fs::write(&path, external).unwrap(),
                    1 => std::os::unix::fs::symlink("missing", &path).unwrap(),
                    _ => fs::create_dir(&path).unwrap(),
                }
            };
            let entry = Edit::Add(json!({"command":"sh"}), false);
            let (code, message) = edit_in(home, "srv", entry, swap_file).unwrap_err();
            assert_eq!(code, 3);
            let meta = fs::symlink_metadata(&path).unwrap();
            match swap {
                0 => assert_eq!(fs::read(&path).unwrap(), external),
                1 => assert!(meta.is_symlink()),
                _ => assert!(meta.is_dir()),
            }
            let expected = if swap == 0 {
                changed.into()
            } else {
                format!("config.json: cannot re-verify before commit: {reason}, nothing written; backup at ")
            };
            assert!(message.starts_with(&expected), "{message}");
            assert_eq!(fs::read_dir(home).unwrap().count(), 3);
        }
    }

    #[test]
    fn write_errors_distinguish_pre_and_post_rename() {
        let error = || io::Error::from_raw_os_error(libc::EIO);
        let errno = format!("os error {}", libc::EIO);
        let op = "sync temporary file";
        let before = before_rename(op, &error(), None);
        let after = sync_directory(Err(error())).unwrap_err();
        for ((code, message), prefix, refused) in [
            (before, "config.json: cannot sync temporary file: ", true),
            (
                after,
                "config.json updated, but directory sync failed: ",
                false,
            ),
        ] {
            assert_eq!(code, 3);
            assert!(message.starts_with(prefix) && message.contains(&errno));
            assert_eq!(message.ends_with(", nothing written"), refused);
        }
    }

    #[test]
    fn another_fd_holding_lock_blocks_edit_for_five_seconds() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let _held = lock_config(home).unwrap();
        let start = Instant::now();
        let error = edit_in(
            home,
            "server",
            Edit::Add(json!({"command":"sh"}), false),
            || {},
        )
        .unwrap_err();
        assert_eq!(error, (3, LOCKED.into()));
        assert!(start.elapsed() >= Duration::from_secs(5));
        assert_eq!(fs::read_dir(home).unwrap().count(), 1);
    }
}
