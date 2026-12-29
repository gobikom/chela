//! chela#893: the one shared hardening step for every child chela spawns to run a
//! user- or config-provided command (bash, the sh fallback, monitor, hooks, MCP stdio and
//! the verify command). The git and tmux children run no user command and use
//! [`scrub_inert_child_std`] instead (chela#294, chela#389); the foreign `claude -p` child loses
//! [`foreign_claude_scrub_keys`].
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
/// subprocess (chela#1288 F6), hook children (B49) and MCP stdio children (chela#1300). `ANTHROPIC_` is in
/// [`CREDENTIAL_ENV_PREFIXES`]; `CHELA_` stays with the callers that strip it (bash, agent-sdk).
/// The [`CREDENTIAL_ENV_SUFFIXES`] families apply to MCP stdio children, the inert git and tmux
/// children and the foreign `claude -p` child; hooks, verify and bash keep them, since a user
/// command may legitimately need its own `*_TOKEN`.
pub const CREDENTIAL_ENV_KEYS: [&str; 11] = [
    "CLAUDE_CONFIG_HOME",
    "CLAUDE_CODE_OAUTH_TOKEN",
    "TAVILY_API_KEY",
    "BRAVE_SEARCH_API_KEY",
    "HAL_API_KEY",
    "DEEPSEEK_API_KEY",
    "OPENCODE_API_KEY",
    "OPENAI_API_KEY",
    "GLM_API_KEY",
    "CHATGPT_CODEX_TOKEN",
    "GROK_SUB_TOKEN",
];

/// Credential variable families removed by prefix: a future `ANTHROPIC_*` secret must not
/// start leaking the day it is introduced. (`bash` also strips `CHELA_`, which is chela's own
/// configuration rather than a credential; callers that want it add it themselves.)
pub const CREDENTIAL_ENV_PREFIXES: [&str; 1] = ["ANTHROPIC_"];

/// chela#1300: credential variable families removed by suffix, so a provider key missing from
/// [`CREDENTIAL_ENV_KEYS`] (`ZAI_API_KEY`) does not reach an MCP stdio child. The suffix matches
/// in any ASCII case (chela#451): Windows names are case-insensitive, and a lower-case
/// `zai_api_key` is a secret too.
pub const CREDENTIAL_ENV_SUFFIXES: [&str; 4] =
    ["_API_KEY", "_ACCESS_TOKEN", "_AUTH_TOKEN", "_SECRET_KEY"];

/// The variables in `keys` that belong to a [`CREDENTIAL_ENV_SUFFIXES`] family.
pub fn credential_family_keys(keys: impl IntoIterator<Item = OsString>) -> Vec<OsString> {
    keys.into_iter()
        .filter(|key| {
            let name = key.to_string_lossy();
            CREDENTIAL_ENV_SUFFIXES.iter().any(|suffix| {
                name.len() > suffix.len()
                    && name.as_bytes()[name.len() - suffix.len()..]
                        .eq_ignore_ascii_case(suffix.as_bytes())
            })
        })
        .collect()
}

/// Remove every [`CREDENTIAL_ENV_SUFFIXES`] variable from `command`'s environment (MCP stdio
/// children, on top of [`scrub_credentials_std`]).
pub fn scrub_credential_families_std(command: &mut std::process::Command) {
    for key in credential_family_keys(std::env::vars_os().map(|(key, _)| key)) {
        command.env_remove(key);
    }
}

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

/// chela#389: git and tmux run no user command, so they lose every credential family on top of
/// the exact keys, the `ANTHROPIC_` prefix and the grant (bash, hooks and verify keep the
/// narrower list: a user command may need its own `*_TOKEN`).
pub fn scrub_inert_child_std(command: &mut std::process::Command) {
    scrub_grant_std(command);
    scrub_credentials_std(command);
    scrub_credential_families_std(command);
    reset_signal_mask_on_exec(command);
}

/// The two credential names the foreign `claude -p` child consumes itself. Operator decision
/// (chela#451 Q8): only these two; any other `ANTHROPIC_*` family name (a Foundry key, say) is
/// dropped, fail closed.
const FOREIGN_CLAUDE_OWN_KEYS: [&str; 2] = ["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"];

/// chela#389: what a foreign `claude -p` child loses from `keys`: the [`CREDENTIAL_ENV_KEYS`]
/// that do not start with `CLAUDE_` (claude reads `CLAUDE_CONFIG_HOME` and
/// `CLAUDE_CODE_OAUTH_TOKEN` itself) and every [`CREDENTIAL_ENV_SUFFIXES`] family member except
/// the two names in `FOREIGN_CLAUDE_OWN_KEYS`. A family name is dropped whatever its prefix,
/// `CLAUDE_` and `ANTHROPIC_` included; a non-family `ANTHROPIC_*` name (`ANTHROPIC_BASE_URL`)
/// is kept.
pub fn foreign_claude_scrub_keys(keys: impl IntoIterator<Item = OsString>) -> Vec<OsString> {
    let exact = CREDENTIAL_ENV_KEYS
        .iter()
        .filter(|key| !key.starts_with("CLAUDE_"))
        .map(OsString::from);
    let families = credential_family_keys(keys)
        .into_iter()
        .filter(|key| !FOREIGN_CLAUDE_OWN_KEYS.contains(&key.to_string_lossy().as_ref()));
    exact.chain(families).collect()
}

/// Exported bash functions arrive as `BASH_FUNC_<name>%%`.
pub const STARTUP_INJECTION_PREFIX: &str = "BASH_FUNC_";

/// The supervisor's one-shot grant (chela-kernel `worker::IRREVERSIBLE_GRANT_ENV`): only the
/// ledger child's own policy reads it; no hook, verify or MCP child inherits it (chela#240).
pub const IRREVERSIBLE_GRANT_ENV: &str = "CHELA_IRREVERSIBLE_GRANT";

/// chela#157 item 248: set by `chela orchestrate` (decision process) and `chela supervise`
/// (worker links) on the chela children they spawn. Such a process, like a sub-agent or a
/// ledger worker, starts only MCP servers with `allow_in_children: true`. Inherited, so a
/// grandchild stays a child.
pub const MCP_CHILD_ENV: &str = "CHELA_MCP_CHILD";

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

/// chela#294: drop the supervisor's one-shot grant from a child that is not the approved ledger
/// child itself (git, tmux, hook, verify, MCP). `CHELA_PARENT_CALL_ID` stays (inherited by design);
/// without the grant it authorises nothing.
pub fn scrub_grant_std(command: &mut std::process::Command) {
    command.env_remove(IRREVERSIBLE_GRANT_ENV);
}

/// Scrub startup-injection variables, the irreversible grant and terminal-client markers, and
/// clear the signal mask on a std `Command`.
/// tokio callers use [`startup_injection_keys`] and `pre_exec(clear_signal_mask)` directly.
pub fn harden_std(command: &mut std::process::Command) {
    // The fixed names always, so one that is set while the spawn waits does not get through.
    let fixed = STARTUP_INJECTION_KEYS.map(OsString::from);
    for key in fixed.into_iter().chain(startup_injection_keys()) {
        command.env_remove(key);
    }
    scrub_grant_std(command);
    command
        .env_remove("CHELA_TERMINAL_CHAT")
        .env_remove("CHELA_INPUT_EVENTS");
    reset_signal_mask_on_exec(command);
}

/// Clear the inherited signal mask in the child before exec; a no-op off Unix.
pub fn reset_signal_mask_on_exec(_command: &mut std::process::Command) {
    #[cfg(unix)]
    // SAFETY: `clear_signal_mask` makes only async-signal-safe calls.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(_command, clear_signal_mask);
    }
}

#[cfg(test)]
mod tests {
    use super::startup_injection_keys;

    /// A child must be stoppable although chela blocks the signal for its own threads. bash keeps
    /// an inherited mask, so without the reset it would outlive its own SIGTERM and exit with 7.
    #[cfg(unix)]
    #[test]
    fn child_starts_with_an_empty_signal_mask() {
        use std::os::unix::process::ExitStatusExt;
        let mut command = std::process::Command::new("bash");
        command.args(["-c", "kill -TERM $$; exit 7"]);
        super::reset_signal_mask_on_exec(&mut command);
        // SAFETY: changes only this thread's mask and restores it before asserting.
        let status = unsafe {
            let mut term: libc::sigset_t = std::mem::zeroed();
            let mut old: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut term);
            libc::sigaddset(&mut term, libc::SIGTERM);
            libc::pthread_sigmask(libc::SIG_BLOCK, &term, &mut old);
            let status = command.status();
            libc::pthread_sigmask(libc::SIG_SETMASK, &old, std::ptr::null_mut());
            status
        };
        assert_eq!(status.unwrap().signal(), Some(libc::SIGTERM));
    }

    /// chela#294: the helper drops the grant and leaves the parent call id inherited.
    #[test]
    fn scrub_grant_std_removes_only_the_grant() {
        let mut command = std::process::Command::new("true");
        super::scrub_grant_std(&mut command);
        let envs: Vec<_> = command.get_envs().collect();
        assert!(envs
            .iter()
            .any(|(key, value)| *key == "CHELA_IRREVERSIBLE_GRANT" && value.is_none()));
        assert!(
            !envs.iter().any(|(key, _)| *key == "CHELA_PARENT_CALL_ID"),
            "the parent call id stays inherited by design"
        );
    }

    /// chela#240: a hook / verify / MCP child never inherits the supervisor's one-shot grant.
    #[test]
    fn harden_std_removes_the_irreversible_grant() {
        let _lock = crate::test_env_lock(); // reads the process env
        let mut command = std::process::Command::new("true");
        super::harden_std(&mut command);
        assert!(command
            .get_envs()
            .any(|(key, value)| key == "CHELA_IRREVERSIBLE_GRANT" && value.is_none()));
    }

    /// Every exact key is removed whatever the ambient environment holds; prefix-matched
    /// variables are removed on top of them (those depend on the environment, so they are
    /// checked through a real child in the kernel's verify test).
    #[test]
    fn scrub_credentials_std_removes_every_listed_key() {
        let _lock = crate::test_env_lock(); // reads the process env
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

    /// chela#1300: any `_API_KEY`/`_ACCESS_TOKEN`/`_AUTH_TOKEN`/`_SECRET_KEY` name is a
    /// credential family member, in any ASCII case (chela#451); the bare suffix and a longer
    /// suffix are not.
    #[test]
    fn credential_family_keys_match_suffixes_in_any_case() {
        let keys = [
            "ZAI_API_KEY",
            "FOO_API_KEY",
            "GH_ACCESS_TOKEN",
            "X_AUTH_TOKEN",
            "AWS_SECRET_KEY",
            "zai_api_key",
            "Gh_Access_Token",
            "_API_KEY",
            "_api_key",
            "FOO_API_KEYS",
            "PATH",
        ]
        .map(std::ffi::OsString::from);
        let found: Vec<String> = super::credential_family_keys(keys)
            .into_iter()
            .map(|key| key.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            found,
            [
                "ZAI_API_KEY",
                "FOO_API_KEY",
                "GH_ACCESS_TOKEN",
                "X_AUTH_TOKEN",
                "AWS_SECRET_KEY",
                "zai_api_key",
                "Gh_Access_Token"
            ]
        );
    }

    fn removed_by(command: &std::process::Command) -> Vec<String> {
        command
            .get_envs()
            .filter(|(_, value)| value.is_none())
            .map(|(key, _)| key.to_string_lossy().into_owned())
            .collect()
    }

    /// chela#389: the inert-child helper drops the grant, every exact key, the prefix family
    /// and the suffix families of a planted ambient variable, and spares a control.
    #[test]
    fn scrub_inert_child_std_removes_grant_keys_and_families() {
        let _lock = crate::test_env_lock();
        std::env::set_var("ZAI_B389_API_KEY", "sk-test-dummy");
        std::env::set_var("ANTHROPIC_B389_PROBE", "sk-test-dummy");
        std::env::set_var("B389_CONTROL", "kept");
        let mut command = std::process::Command::new("true");
        super::scrub_inert_child_std(&mut command);
        let removed = removed_by(&command);
        for var in ["ZAI_B389_API_KEY", "ANTHROPIC_B389_PROBE", "B389_CONTROL"] {
            std::env::remove_var(var);
        }
        let want = [
            super::IRREVERSIBLE_GRANT_ENV,
            "ZAI_B389_API_KEY",
            "ANTHROPIC_B389_PROBE",
        ];
        for key in want.into_iter().chain(super::CREDENTIAL_ENV_KEYS) {
            assert!(removed.iter().any(|r| r == key), "{key} not removed");
        }
        assert!(!removed.iter().any(|r| r == "B389_CONTROL"));
    }

    /// chela#389: a foreign `claude -p` child loses non-Anthropic provider keys and families but
    /// keeps the Anthropic credentials and `CLAUDE_*` it consumes itself.
    #[test]
    fn foreign_claude_scrub_keys_keep_claudes_own_credentials() {
        let ambient = [
            "OPENAI_API_KEY",
            "ZAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "ANTHROPIC_FOUNDRY_API_KEY",
            "ANTHROPIC_BASE_URL",
            "CLAUDE_X_API_KEY",
            "PATH",
        ]
        .map(std::ffi::OsString::from);
        let found: Vec<String> = super::foreign_claude_scrub_keys(ambient)
            .into_iter()
            .map(|k| k.to_string_lossy().into_owned())
            .collect();
        for key in [
            "OPENAI_API_KEY",
            "ZAI_API_KEY",
            "CHATGPT_CODEX_TOKEN",
            "GROK_SUB_TOKEN",
            // chela#451 Q8: only the two names claude reads survive, fail closed.
            "ANTHROPIC_FOUNDRY_API_KEY",
            "CLAUDE_X_API_KEY",
        ] {
            assert!(found.iter().any(|f| f == key), "{key} kept");
        }
        for key in [
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "CLAUDE_CONFIG_HOME",
            "ANTHROPIC_BASE_URL",
            "PATH",
        ] {
            assert!(!found.iter().any(|f| f == key), "{key} wrongly scrubbed");
        }
    }

    /// chela#279: the planted variables live on a child `Command` only, so no other test in
    /// this process (one that spawns bash, say) ever inherits a malformed `BASH_FUNC_cd%%`.
    #[test]
    fn startup_injection_keys_matches_prefix_and_exact() {
        let _lock = crate::test_env_lock(); // reads the process env
        let planted = [
            "BASH_FUNC_cd%%",
            "BASH_ENV",
            "ENV",
            "PS4",
            "SHELLOPTS",
            "BASHOPTS",
        ];
        let controls = ["BASH", "BASHOPTSX", "ENVIRONMENT"];
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child.args([
            "--exact",
            "child_env::tests::startup_injection_child",
            "--nocapture",
            "--test-threads=1",
        ]);
        for key in planted.iter().chain(controls.iter()) {
            child.env(key, "x");
        }
        // Guards a vacuous pass: "1 passed" proves the child test ran (not filtered out) and the
        // marker line proves the planted env reached it.
        let out = child.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success()
                && stdout.contains("1 passed")
                && stdout.contains("planted-env-seen"),
            "child failed or did not run: {stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Body of the test above; runs for real only in the child, which has the planted keys.
    #[test]
    fn startup_injection_child() {
        if std::env::var_os("BASH_FUNC_cd%%").is_none() {
            return;
        }
        // Lets the parent tell a real run from a vacuous one (`--nocapture` keeps it).
        println!("planted-env-seen");
        let planted = [
            "BASH_FUNC_cd%%",
            "BASH_ENV",
            "ENV",
            "PS4",
            "SHELLOPTS",
            "BASHOPTS",
        ];
        let controls = ["BASH", "BASHOPTSX", "ENVIRONMENT"];
        let found: Vec<String> = startup_injection_keys()
            .into_iter()
            .map(|k| k.to_string_lossy().into_owned())
            .collect();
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
