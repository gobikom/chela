//! chela#893: the one shared hardening step for every child chela spawns to run a
//! user- or config-provided command (bash, the sh fallback, monitor, hooks, MCP stdio and
//! the verify command).
//!
//! Two inherited states can hijack or deafen such a child. A shell reads startup-injection
//! variables before it runs anything: `BASH_ENV` (sourced by non-interactive bash), `ENV`
//! (sh/POSIX mode), exported `BASH_FUNC_<name>%%` functions, `SHELLOPTS`/`BASHOPTS`
//! (imported options) and `PS4` (expanded under `set -x`). And chela blocks the terminal
//! signals process-wide, which a forked child inherits.

use std::ffi::OsString;
use std::io;

/// Startup-injection variables removed by exact name.
pub const STARTUP_INJECTION_KEYS: [&str; 5] = ["BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS", "PS4"];

/// Credential variables removed from a child by exact name: provider and tool API keys and
/// the Claude CLI's own. One list for `bash` children, the verify command, the agent-sdk
/// subprocess (chela#1288 F6) and hook children (B49). `ANTHROPIC_` is in
/// [`CREDENTIAL_ENV_PREFIXES`]; `CHELA_` stays with the callers that strip it (bash, agent-sdk).
pub const CREDENTIAL_ENV_KEYS: [&str; 9] = [
    "CLAUDE_CONFIG_HOME",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "TAVILY_API_KEY",
    "BRAVE_SEARCH_API_KEY",
    "HAL_API_KEY",
    "DEEPSEEK_API_KEY",
    "OPENCODE_API_KEY",
    "OPENAI_API_KEY",
    "GLM_API_KEY",
];

/// Credential variable families removed by prefix: a future `ANTHROPIC_*` secret must not
/// start leaking the day it is introduced. (`bash` also strips `CHELA_`, which is chela's own
/// configuration rather than a credential; callers that want it add it themselves.)
pub const CREDENTIAL_ENV_PREFIXES: [&str; 1] = ["ANTHROPIC_"];

/// Remove [`CREDENTIAL_ENV_KEYS`] and every [`CREDENTIAL_ENV_PREFIXES`] variable from
/// `command`'s environment.
pub fn scrub_credentials_std(command: &mut std::process::Command) {
    for key in CREDENTIAL_ENV_KEYS {
        command.env_remove(key);
    }
    for (key, _) in std::env::vars_os() {
        let name = key.to_string_lossy();
        if CREDENTIAL_ENV_PREFIXES.iter().any(|p| name.starts_with(p)) {
            command.env_remove(&key);
        }
    }
}

/// Exported bash functions arrive as `BASH_FUNC_<name>%%`.
pub const STARTUP_INJECTION_PREFIX: &str = "BASH_FUNC_";

/// The startup-injection variables present in this process's environment right now.
#[must_use]
pub fn startup_injection_keys() -> Vec<OsString> {
    std::env::vars_os()
        .map(|(key, _)| key)
        .filter(|key| {
            let name = key.to_string_lossy();
            STARTUP_INJECTION_KEYS.contains(&name.as_ref())
                || name.starts_with(STARTUP_INJECTION_PREFIX)
        })
        .collect()
}

/// SO#1603: chela blocks the terminal signals process-wide (`prepare_process_signals`), and a
/// spawned child inherits the mask. dash cleared it at startup; bash keeps it, which would
/// leave the model's command deaf to SIGINT/SIGTERM. Start every tool child with an empty mask.
///
/// Runs between fork and exec (`pre_exec`), so it makes only async-signal-safe calls.
///
/// # Errors
/// The `sigemptyset` or `pthread_sigmask` failure, which aborts the spawn.
#[cfg(unix)]
pub fn clear_signal_mask() -> io::Result<()> {
    // SAFETY: sigemptyset/pthread_sigmask on a local set, between fork and exec.
    unsafe {
        let mut empty: libc::sigset_t = std::mem::zeroed();
        if libc::sigemptyset(&mut empty) != 0 {
            return Err(io::Error::last_os_error());
        }
        // pthread_sigmask returns its error number and does not set errno (review R1).
        let rc = libc::pthread_sigmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
    }
    Ok(())
}

/// Off unix there is no POSIX signal mask to inherit, so there is nothing to clear: a no-op
/// that grants nothing (chela#1178 T4).
///
/// # Errors
/// Never.
#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)] // same signature as the unix fn, which can fail
pub fn clear_signal_mask() -> io::Result<()> {
    Ok(())
}

/// Scrub the startup-injection variables and clear the signal mask on a std `Command`.
/// tokio callers use [`startup_injection_keys`] and `pre_exec(clear_signal_mask)` directly.
pub fn harden_std(command: &mut std::process::Command) {
    for key in startup_injection_keys() {
        command.env_remove(key);
    }
    #[cfg(unix)]
    // SAFETY: `clear_signal_mask` makes only async-signal-safe calls.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(command, clear_signal_mask);
    }
}

#[cfg(test)]
mod tests {
    use super::startup_injection_keys;

    /// Every exact key is removed whatever the ambient environment holds; prefix-matched
    /// variables are removed on top of them (those depend on the environment, so they are
    /// checked through a real child in the kernel's verify test).
    #[test]
    fn scrub_credentials_std_removes_every_listed_key() {
        let mut command = std::process::Command::new("true");
        super::scrub_credentials_std(&mut command);
        let removed: Vec<String> = command
            .get_envs()
            .filter(|(_, value)| value.is_none())
            .map(|(key, _)| key.to_string_lossy().into_owned())
            .collect();
        for key in super::CREDENTIAL_ENV_KEYS {
            assert!(removed.iter().any(|r| r == key), "{key} not removed");
        }
    }

    #[test]
    fn startup_injection_keys_matches_prefix_and_exact() {
        // The only test in this crate that touches the environment, so no lock is shared.
        let planted = [
            "BASH_FUNC_cd%%",
            "BASH_ENV",
            "ENV",
            "PS4",
            "SHELLOPTS",
            "BASHOPTS",
        ];
        let controls = ["BASH", "BASHOPTSX", "ENVIRONMENT"];
        let saved: Vec<_> = planted
            .iter()
            .chain(controls.iter())
            .map(|k| (*k, std::env::var_os(k)))
            .collect();
        for key in planted.iter().chain(controls.iter()) {
            std::env::set_var(key, "x");
        }
        let found: Vec<String> = startup_injection_keys()
            .into_iter()
            .map(|k| k.to_string_lossy().into_owned())
            .collect();
        for (key, value) in saved {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
        for key in planted {
            assert!(
                found.iter().any(|f| f == key),
                "{key} not scrubbed: {found:?}"
            );
        }
        for key in controls {
            assert!(
                !found.iter().any(|f| f == key),
                "{key} wrongly scrubbed: {found:?}"
            );
        }
    }
}
