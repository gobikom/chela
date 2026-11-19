use chela_kernel::config::{default_home, ChelaConfig, ConfigError};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const USAGE: &str = "Usage: chela mcp list|add|remove|check";
type Failure = (u8, String);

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
            eprintln!("chela mcp: {message}");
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
        ["--help" | "-h"] => println!("{USAGE}"),
        ["list"] => list(&default_home().map_err(|_| usage("cannot resolve CHELA_HOME"))?)?,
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

fn valid_name(name: &str) -> bool {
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

fn parse_add(flags: &[&str]) -> Result<(Value, bool), Failure> {
    let mut entry = serde_json::Map::new();
    let (mut args, mut token_file, mut replace) = (Vec::new(), None, false);
    let mut iter = flags.iter().copied().enumerate();
    while let Some((index, flag)) = iter.next() {
        let (key, expected) = match flag {
            "--command" => ("command", "non-empty command"),
            "--url" => ("url", "http(s) URL"),
            "--auth-token-file" => ("auth_token", "non-empty file path"),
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
        if entry.contains_key(key) || (flag == "--auth-token-file" && token_file.is_some()) {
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
    if !args.is_empty() {
        entry.insert("args".into(), json!(args));
    }
    if let Some(path) = token_file {
        entry.insert("auth_token".into(), json!(read_token(path)?));
    }
    Ok((Value::Object(entry), replace))
}

fn read_token(path: &Path) -> Result<String, Failure> {
    const LIMIT: u64 = 8192;
    let reject = |reason: &str| usage(&format!("--auth-token-file {}: {reason}", path.display()));
    let failed = |error: io::Error| match (error.raw_os_error(), error.kind()) {
        (Some(libc::ELOOP), _) => reject("symlink (not followed)"),
        (_, io::ErrorKind::NotFound) => reject("not found"),
        (_, io::ErrorKind::PermissionDenied) => reject("permission denied"),
        _ => reject(&format!("cannot read: {}", cause(&error))),
    };
    let file = open_read(path).map_err(failed)?;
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

fn read_config(home: &Path) -> Result<ChelaConfig, Failure> {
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
            Ok(()) => println!("{name}: ok"),
            Err(reason) => {
                println!("{name}: error: {reason}");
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

fn list(home: &Path) -> Result<(), Failure> {
    let config = read_config(home)?;
    let mut entries: Vec<_> = config.mcp_servers().iter().collect();
    entries.sort_unstable_by_key(|(name, _)| *name);
    if entries.is_empty() {
        println!("no MCP servers configured");
    }
    for (name, entry) in entries {
        let parsed_url = entry.url.as_deref().and_then(http_url);
        if entry.command.is_none() && parsed_url.is_none() {
            let label = if valid_name(name) {
                name.as_str()
            } else {
                "<server>"
            };
            eprintln!("warning: server {label}: url is not http(s); review its config.json entry");
        }
        let (transport, target) = match &entry.command {
            Some(command) => (
                "stdio",
                std::iter::once(command.as_str())
                    .chain(entry.args.iter().map(String::as_str))
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
            None => (
                "http",
                parsed_url.map_or_else(
                    || "<invalid URL>".into(),
                    |url| url.origin().ascii_serialization(),
                ),
            ),
        };
        let timeout = entry
            .timeout_secs
            .map_or_else(|| "default".into(), |n| n.to_string());
        let token = if entry.auth_token.is_some() {
            " auth_token=set"
        } else {
            ""
        };
        let mut keys: Vec<_> = entry.env.keys().map(String::as_str).collect();
        keys.sort_unstable();
        let env = if keys.is_empty() {
            String::new()
        } else {
            format!(" env=[{}]", keys.join(","))
        };
        println!(
            "{name} {transport} {target} autoload={} timeout_secs={timeout}{token}{env}",
            entry.autoload
        );
    }
    Ok(())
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

fn edit(name: &str, entry: Option<Value>, replace: bool) -> Result<(), Failure> {
    let home = default_home().map_err(|_| usage("cannot resolve CHELA_HOME"))?;
    edit_in(&home, name, entry, replace, || {})?;
    println!("applies to sessions started after this change; running sessions are unaffected");
    Ok(())
}

fn edit_in(
    home: &Path,
    name: &str,
    entry: Option<Value>,
    replace: bool,
    before_compare: impl FnOnce(),
) -> Result<(), Failure> {
    let add = entry.is_some();
    let unchanged = |op, e: io::Error| before_rename(op, &e, None);
    if add {
        fs::create_dir_all(home).map_err(|e| unchanged("create config directory", e))?;
    } else if !home
        .try_exists()
        .map_err(|e| unchanged("stat config directory", e))?
    {
        return Err(usage("server does not exist"));
    }
    let _lock = lock(home)?;
    let path = home.join("config.json");
    let old = snapshot(&path).map_err(snapshot_failure)?;
    let mut value = parse_config(old.as_ref().map_or(&[], |s| s.bytes.as_slice()))?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| usage("config.json must be an object"))?;
    let servers = object
        .entry("mcp_servers")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| usage("mcp_servers must be an object"))?;
    if let Some(entry) = entry {
        if !replace && servers.contains_key(name) {
            return Err(usage("server already exists; pass --replace"));
        }
        servers.insert(name.into(), entry);
    } else if servers.remove(name).is_none() {
        return Err(usage("server does not exist"));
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
        return Err((3, "config.json changed during edit, nothing written".into()));
    }
    temp.persist(path)
        .map_err(|e| failed("rename temporary file", e.error))?;
    sync_directory(File::open(home).and_then(|dir| dir.sync_all()))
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

fn lock(home: &Path) -> Result<File, Failure> {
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
                    return Err((3, "config.json is locked".into()));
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
                        eprintln!(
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
            let entry = Some(json!({"command":"sh"}));
            let (code, message) = edit_in(home, "srv", entry, false, swap_file).unwrap_err();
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
        let _held = lock(home).unwrap();
        let start = Instant::now();
        let error =
            edit_in(home, "server", Some(json!({"command":"sh"})), false, || {}).unwrap_err();
        assert_eq!(error, (3, "config.json is locked".into()));
        assert!(start.elapsed() >= Duration::from_secs(5));
        assert_eq!(fs::read_dir(home).unwrap().count(), 1);
    }
}
