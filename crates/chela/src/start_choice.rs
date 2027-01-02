//! chela#815: which model a start with none chosen uses, and the short model names.
//!
//! A subscription sign-in may be picked for the person; a paid credential never is. Reading
//! the sign-ins writes, refreshes and imports nothing.

use std::time::Duration;

use chela_context::store::SessionStore;
use chela_kernel::{ChelaConfig, ModelSource};
use chela_providers::claude_login::ClaudeLogin;
use chela_providers::codex_auth_store::{load_in, peek_codex_cli, AuthStore};
use chela_providers::model_registry::{self, Lookup, Registry};
use chela_providers::{provider::resolve_provider_auth, ApiError, CodexAuth, ProviderKind};

use crate::terminal_ux;

/// Inside the 3 s the terminal UI gives this command, so a slow `claude` is only `unknown`.
const CLAUDE_LIMIT: Duration = Duration::from_secs(2);

struct Provider {
    id: &'static str,
    name: &'static str,
    /// How to sign in; `None` for a provider that takes an API key.
    login: Option<&'static str>,
    key: Option<ProviderKind>,
    /// `(model, short name)`; the first is the default of a subscription.
    models: &'static [(&'static str, &'static str)],
    /// The model-name shape to suggest when there is no short name.
    shape: &'static str,
}

const fn signin(
    id: &'static str,
    name: &'static str,
    login: &'static str,
    models: &'static [(&'static str, &'static str)],
) -> Provider {
    Provider {
        id,
        name,
        login: Some(login),
        key: None,
        models,
        shape: "",
    }
}

const fn keyed(
    id: &'static str,
    name: &'static str,
    kind: ProviderKind,
    shape: &'static str,
) -> Provider {
    Provider {
        id,
        name,
        login: None,
        key: Some(kind),
        models: &[],
        shape,
    }
}

const PROVIDERS: [Provider; 8] = [
    signin(
        "codex",
        "Codex",
        "chela login codex",
        &[("chatgpt-codex/gpt-6.2-sol", "sol")],
    ),
    signin(
        "claude_code",
        "Claude Code",
        "claude auth login",
        &[
            ("agent/sonnet", "sonnet"),
            ("agent/opus", "opus"),
            ("agent/haiku", "haiku"),
        ],
    ),
    signin(
        "grok",
        "Grok",
        "chela login grok",
        &[("grok-sub/grok-4.7", "grok")],
    ),
    Provider {
        models: &[("opencode/deepseek-v4.1-flash", "deepseek")],
        ..keyed(
            "opencode",
            "OpenCode",
            ProviderKind::OpenCode,
            "opencode/<name>",
        )
    },
    keyed("openai", "OpenAI", ProviderKind::OpenAI, "gpt-<name>"),
    keyed(
        "anthropic",
        "Anthropic",
        ProviderKind::Anthropic,
        "claude-<name>",
    ),
    keyed("zai", "Z.ai", ProviderKind::GLM, "glm-<name>"),
    keyed(
        "deepseek",
        "DeepSeek",
        ProviderKind::DeepSeek,
        "deepseek-<name>",
    ),
];

#[derive(Clone, Copy, Debug, PartialEq)]
enum State {
    Ready,
    Expired,
    SignedOut,
    NeedsKey,
    Unknown,
}

impl State {
    fn label(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Expired => "expired",
            Self::SignedOut => "signed_out",
            Self::NeedsKey => "needs_key",
            Self::Unknown => "unknown",
        }
    }
}

struct Row {
    provider: &'static Provider,
    state: State,
    source: &'static str,
    paid: bool,
}

#[derive(Debug, PartialEq)]
enum Choice {
    Configured,
    /// The one subscription sign-in.
    One(&'static str),
    /// The built-in model on the API key that was already paying for it.
    PaidDefault,
    Ask,
    None,
}

/// `model` is what a start would use now; `built_in` is the config's model before the
/// person's registry, so a remapped default counts as their choice.
fn decide(source: ModelSource, built_in: &str, model: &str, rows: &[Row]) -> Choice {
    if source != ModelSource::Default || model != built_in {
        return Choice::Configured;
    }
    let ready = || rows.iter().filter(|row| row.state == State::Ready);
    let mut subscriptions = ready().filter(|row| !row.paid);
    match (subscriptions.next(), subscriptions.next()) {
        (Some(only), Option::None) => return Choice::One(only.provider.id),
        (Some(_), Some(_)) => return Choice::Ask,
        _ => {}
    }
    let default_provider = chela_providers::provider_name_for_model(model);
    if ready().any(|row| row.provider.id == default_provider) {
        Choice::PaidDefault
    } else if ready().next().is_some() {
        Choice::Ask
    } else {
        Choice::None
    }
}

fn store_state(loaded: Result<Option<CodexAuth>, ApiError>) -> (State, &'static str) {
    match loaded {
        // A lapsed access token is routine: a start refreshes it. Only one it cannot is dead.
        Ok(Some(auth)) if auth.is_expired(30) && auth.refresh_token.is_empty() => {
            (State::Expired, "device_auth")
        }
        Ok(Some(_)) => (State::Ready, "device_auth"),
        Ok(Option::None) => (State::SignedOut, "none"),
        Err(_) => (State::Unknown, "unknown"),
    }
}

/// `claude` is asked only when `ask_claude`: its answer can matter to no configured model.
fn rows(ask_claude: bool) -> Vec<Row> {
    PROVIDERS
        .iter()
        .map(|provider| {
            let mut paid = provider.key.is_some();
            let (state, source) = match provider.id {
                "codex" => match store_state(load_in(AuthStore::Codex, "default")) {
                    // The Codex CLI's own login works too: a start imports it.
                    (State::SignedOut, _) => match store_state(peek_codex_cli()) {
                        (State::Ready, _) => (State::Ready, "codex_cli"),
                        (state, _) => (state, "codex_cli"),
                    },
                    own => own,
                },
                "grok" => store_state(load_in(AuthStore::Grok, "default")),
                "claude_code" if !ask_claude => (State::Unknown, "not_checked"),
                "claude_code" => {
                    let (login, subscription) =
                        chela_providers::claude_login::claude_subscription(CLAUDE_LIMIT);
                    paid = login == ClaudeLogin::SignedIn && !subscription;
                    let state = match login {
                        ClaudeLogin::SignedIn => State::Ready,
                        ClaudeLogin::SignedOut | ClaudeLogin::Unknown("claude_missing") => {
                            State::SignedOut
                        }
                        ClaudeLogin::Unknown(_) => State::Unknown,
                    };
                    (state, login.row().1)
                }
                // The environment only, exactly as the start resolves it.
                _ => match provider.key.map(resolve_provider_auth) {
                    Some(Ok(_)) => (State::Ready, "env"),
                    Some(Err(ApiError::MissingProviderKey { .. })) => (State::NeedsKey, "none"),
                    _ => (State::Unknown, "env"),
                },
            };
            Row {
                provider,
                state,
                source,
                paid,
            }
        })
        .collect()
}

/// The lines a person is told about the decision; none for a configured model.
fn notice(
    choice: &Choice,
    model: &str,
    rows: &[Row],
    config_at: &str,
    registry: Option<&Registry>,
) -> Vec<String> {
    // A check that did not finish may hide another sign-in: a pick says which.
    let unchecked = |row: &&Row| row.state == State::Unknown && row.source != "not_checked";
    let unchecked: Vec<_> = (rows.iter().filter(unchecked))
        .map(|row| row.provider.name)
        .collect();
    let unchecked = match unchecked.is_empty() {
        true => String::new(),
        false => format!("; {} could not be checked", unchecked.join(", ")),
    };
    let using = |model: &str, why: String| {
        let short = model.rsplit('/').next().unwrap_or(model);
        vec![format!(
            "chela: using {short} ({why}){unchecked}. Change it with /model."
        )]
    };
    let mut lines = match choice {
        Choice::Configured => return Vec::new(),
        Choice::One(id) => {
            let name = rows.iter().find(|row| row.provider.id == *id);
            let name = name.map_or(*id, |row| row.provider.name);
            return using(model, format!("{name} sign-in"));
        }
        Choice::PaidDefault => {
            let id = chela_providers::provider_name_for_model(model);
            let name = rows.iter().find(|row| row.provider.id == id);
            let name = name.map_or(id, |row| row.provider.name);
            return using(
                &terminal_ux::model_label(model),
                format!("{name}, paid API key"),
            );
        }
        Choice::Ask => vec!["chela: no model chosen. Start with one of:".to_string()],
        Choice::None => {
            // An expired or unchecked sign-in is listed below: do not say there is none.
            let seen = |row: &Row| matches!(row.state, State::Expired | State::Unknown);
            let usable = if rows.iter().any(seen) { "usable " } else { "" };
            let mut lines = vec![format!(
                "chela: no {usable}sign-in or API key found. Sign in with:"
            )];
            for row in rows {
                if let Some(login) = row.provider.login {
                    lines.push(format!("  {login:<20} {} subscription", row.provider.name));
                }
            }
            let keys: Vec<_> = rows
                .iter()
                .filter_map(|row| row.provider.key.map(ProviderKind::api_key_env))
                .collect();
            lines.push(format!("or set an API key: {}", keys.join(", ")));
            lines
        }
    };
    for row in rows.iter().filter(|row| row.state == State::Ready) {
        // A Claude Code login that is no claude.ai one may be a key or a gateway.
        let kind = match (row.paid, row.provider.login) {
            (false, _) => "sign-in",
            (true, Some(_)) => "signed in, not with claude.ai: may be billed",
            (true, None) => "paid API key",
        };
        // A short name the person's registry has means their model, maybe a paid one: this
        // row is then started by its full id.
        let by_id = |(model, short): &(&str, &str)| {
            theirs(short, registry).then(|| format!("chela --model {model}"))
        };
        let command = match row.provider.models.first() {
            Some(first) => by_id(first).unwrap_or_else(|| format!("chela {}", first.1)),
            Option::None => format!("chela --model {}", row.provider.shape),
        };
        let mut line = format!("  {command:<32} {}, {kind}", row.provider.name);
        let also: Vec<_> = (row.provider.models.iter().skip(1))
            .map(|m| by_id(m).unwrap_or_else(|| m.1.to_string()))
            .collect();
        if !also.is_empty() {
            line.push_str(&format!(" (also: {})", also.join(", ")));
        }
        lines.push(line);
    }
    for row in rows {
        let name = row.provider.name;
        match (row.state, row.provider.login) {
            (State::Expired, Some(login)) => {
                lines.push(format!("  {name}: sign-in expired, run `{login}`"));
            }
            (State::Unknown, _) => lines.push(format!("  {name}: sign-in could not be checked")),
            _ => {}
        }
    }
    lines.push(format!("To keep one, set \"model\" in {config_at}."));
    lines
}

fn registry() -> Option<Registry> {
    let home = crate::model_registry_home();
    match model_registry::locate(Option::None, crate::model_registry_env(), home) {
        Lookup::Found(path) => model_registry::load(&path).ok(),
        _ => Option::None,
    }
}

/// `--model`'s value for a short name: the name itself when the person's registry has it.
fn short_model(short: &str, registry: Option<&Registry>) -> Option<String> {
    let mut models = PROVIDERS.iter().flat_map(|provider| provider.models);
    let (model, _) = models.find(|(_, known)| *known == short)?;
    Some(
        if theirs(short, registry) {
            short
        } else {
            model
        }
        .to_string(),
    )
}

fn theirs(short: &str, registry: Option<&Registry>) -> bool {
    registry.is_some_and(|r| r.aliases.contains_key(short))
}

/// `chela sol` is `chela --model <id>`: only with both streams terminals, only as the first
/// word, and with nothing after it but other chat options.
pub fn expand_short(args: Vec<String>, stdin_tty: bool, stdout_tty: bool) -> Vec<String> {
    expand_with(args, stdin_tty && stdout_tty, registry)
}

fn expand_with(
    mut args: Vec<String>,
    terminal: bool,
    registry: impl FnOnce() -> Option<Registry>,
) -> Vec<String> {
    let Some((first, rest)) = args.split_first() else {
        return args;
    };
    // Any option may follow, checked by the command as after `--model`; a second model or
    // a stray word leaves the arguments to be refused as they are.
    let plain_rest = rest.first().is_none_or(|next| next.starts_with('-'))
        && !rest.iter().any(|a| a.split('=').next() == Some("--model"));
    if !terminal || !plain_rest || short_model(first, Option::None).is_none() {
        return args;
    }
    if let Some(model) = short_model(first, registry().as_ref()) {
        args.splice(..1, ["--model".to_string(), model]);
    }
    args
}

/// The exact thing to type or set so that `provider` can be used.
fn fix(provider: &Provider, state: State) -> String {
    match (provider.login, provider.key) {
        (Some(login), _) => login.to_string(),
        (_, Some(_)) if state == State::Ready => format!("/model {}", provider.shape),
        (_, Some(kind)) => format!("set {}, then start again", kind.api_key_env()),
        _ => String::new(),
    }
}

/// `chela models --set-default <id> [--json]`: writes only `model` in config.json.
pub fn set_default(id: &str, json: bool) -> i32 {
    let (saved, line) = save_default(id);
    let code = i32::from(!saved);
    if json {
        let report = serde_json::json!({"schema": 1, "saved": saved, "line": line});
        return match crate::write_status_json(&report) {
            0 => code,
            failed => failed,
        };
    }
    chela_transport::fprintln!("{line}");
    code
}

/// A registry alias, a model of the table, or a string shaped like a model id.
fn is_model_id(id: &str, registry: Option<&Registry>) -> bool {
    let bare = id.strip_prefix(chela_providers::AGENT_MODEL_PREFIX);
    let bare = bare.unwrap_or(id);
    let shaped = bare != "(custom)" && terminal_ux::model_label(bare) == bare;
    let last = bare.rsplit('/').next().unwrap_or(bare);
    theirs(id, registry) || shaped && !last.is_empty() && !last.starts_with('-')
}

#[cfg(not(unix))]
fn save_default(_: &str) -> (bool, String) {
    let line = "chela: saving a default is not available on this system.";
    (false, line.into())
}

#[cfg(unix)]
fn save_default(id: &str) -> (bool, String) {
    use crate::mcp_cli::{edit_config, CHANGED, LOCKED};
    const REFUSED: &str = "chela: the default was not saved, and config.json is unchanged. It \
                           must be a plain file (not a link) holding valid settings.";
    let registry = registry();
    if !is_model_id(id, registry.as_ref()) {
        return (false, "chela: that is not a model name.".into());
    }
    let Ok(home) = chela_kernel::config::default_home() else {
        return (false, REFUSED.into());
    };
    let written = edit_config(&home, |object| {
        let old = object.insert("model".into(), id.into());
        Ok(old.as_ref().and_then(|value| value.as_str()) != Some(id))
    });
    // The editor's other messages may quote the file: only its fixed ones pass.
    match written {
        Err((_, why)) if why == LOCKED || why == CHANGED => {
            return (false, format!("chela: the default was not saved: {why}."));
        }
        Err((_, why)) if why.starts_with("config.json updated") => {}
        Err(_) => return (false, REFUSED.into()),
        Ok(_) => {}
    }
    let model = crate::resolve_model_name(registry.as_ref(), id);
    let shown = chela_providers::sanitize_for_terminal(id);
    let mut line = format!("chela: {shown} is now the default.");
    line.push_str(billing(&model, claude_ai));
    if ChelaConfig::load().is_ok_and(|c| c.model_source() == ModelSource::Env) {
        line.push_str(" CHELA_MODEL is set, and it wins over the saved default.");
    }
    (true, line)
}

fn report(config: &ChelaConfig, registry: Option<&Registry>, rows: &[Row]) -> serde_json::Value {
    let model = crate::resolve_model_name(registry, config.model());
    let choice = decide(config.model_source(), config.model(), &model, rows);
    let (kind, reason, chosen) = match &choice {
        Choice::Configured => ("configured", "model_set", Some(model.clone())),
        Choice::One(id) => {
            let row = rows.iter().find(|row| row.provider.id == *id);
            let default = row.and_then(|row| row.provider.models.first());
            ("one", "one_signin", default.map(|m| m.0.to_string()))
        }
        Choice::PaidDefault => ("paid_default", "paid_api_key", Some(model.clone())),
        Choice::Ask => ("ask", "several_or_paid_only", Option::None),
        Choice::None => ("none", "no_signin", Option::None),
    };
    let chela_home_set = matches!(chela_transport::home::explicit_chela_home(), Ok(Some(_)));
    let lines = notice(
        &choice,
        chosen.as_deref().unwrap_or(""),
        rows,
        terminal_ux::config_label(chela_home_set),
        registry,
    );
    let providers: Vec<_> = rows
        .iter()
        .map(|row| {
            let models: Vec<_> = row
                .provider
                .models
                .iter()
                .map(|(_, short)| {
                    serde_json::json!({"id": short_model(short, registry), "short": short})
                })
                .collect();
            serde_json::json!({
                "id": row.provider.id, "name": row.provider.name, "state": row.state.label(),
                "source": row.source, "paid": row.paid, "models": models,
                "fix": fix(row.provider, row.state),
            })
        })
        .collect();
    // A configured model may be any string: only an id-shaped one is echoed.
    let shown = match &choice {
        Choice::One(_) => chosen,
        _ => chosen.map(|model| match model.strip_prefix("agent/") {
            Some(name) if terminal_ux::model_label(name) == name => model,
            _ => terminal_ux::model_label(&model),
        }),
    };
    serde_json::json!({
        "schema": 1,
        "decision": {"kind": kind, "model": shown, "reason": reason},
        "providers": providers,
        "notice": lines,
    })
}

/// The recorded model a resume in `cwd` should start on: only where the built-in default
/// would be used, and only a string shaped like a model id. With it, the session's id when
/// another process holds that session.
fn recorded(
    config: &ChelaConfig,
    registry: Option<&Registry>,
    store: &std::path::Path,
    cwd: Option<&str>,
    named: Option<&str>,
) -> Option<(String, Option<String>)> {
    let built_in = config.model();
    if config.model_source() != ModelSource::Default
        || crate::resolve_model_name(registry, built_in) != built_in
    {
        return None;
    }
    let cwd = match cwd {
        Some(dir) => std::fs::canonicalize(dir),
        Option::None => std::env::current_dir(),
    };
    let (session, record, free) =
        SessionStore::resume_row(store, &cwd.ok()?.to_string_lossy(), named)?;
    // What the start would really run: aliases applied, and no second alias left to apply.
    let resolved = crate::resolve_model_name(registry, &record);
    let prefix = chela_providers::CHELA_MODEL_PREFIX;
    let model = resolved
        .strip_prefix(prefix)
        .unwrap_or(&resolved)
        .to_string();
    let id = model.strip_prefix("agent/").unwrap_or(&model);
    let last = id.rsplit('/').next().unwrap_or(id);
    let shaped = id != "(custom)" && !last.starts_with('-') && terminal_ux::model_label(id) == id;
    let usable = shaped && crate::resolve_model_name(registry, &model) == model;
    usable.then(|| (model, (!free).then_some(session)))
}

/// Whether `claude` reports a claude.ai sign-in: the only one known to be a subscription.
fn claude_ai() -> bool {
    let login = chela_providers::claude_login::claude_subscription(CLAUDE_LIMIT);
    login == (ClaudeLogin::SignedIn, true)
}

const IN_USE: &str = "chela: that session is in use by another chela. After a forced quit, \
                      try again in 2 minutes.";

/// What to add when `model` may cost money. Only a subscription-only route goes without a
/// word.
fn billing(model: &str, claude_ai: impl FnOnce() -> bool) -> &'static str {
    if model.starts_with(chela_providers::AGENT_MODEL_PREFIX) {
        match claude_ai() {
            true => "",
            false => " It may be billed: no claude.ai sign-in confirmed.",
        }
    } else {
        match ProviderKind::detect(model) {
            ProviderKind::ChatGptCodex | ProviderKind::Grok => "",
            _ => " This may use a paid API key.",
        }
    }
}

/// The resume line, which also says when carrying on may cost money: the session record
/// does not say how it was paid for.
fn resuming(model: &str, claude_ai: impl FnOnce() -> bool) -> String {
    let note = billing(model, claude_ai);
    format!("chela: resuming on {model}.{note} Change it with /model.")
}

/// A resume on a terminal, with no model chosen, starts on the session's own model.
pub(crate) fn resume_on_record(mut options: crate::CommonOptions) -> crate::CommonOptions {
    use std::io::IsTerminal;
    let terminal = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let resumes = options.resume || options.continue_session;
    let chosen =
        options.model.is_some() || options.model_registry_path.is_some() || options.auth.is_some();
    if !terminal || !resumes || !options.persist || chosen || options.input_format.is_some() {
        return options;
    }
    let Ok(config) = ChelaConfig::load() else {
        return options;
    };
    let named = options.continue_id.as_deref().filter(|_| !options.resume);
    let store = SessionStore::default_path();
    let cwd = options.cwd.as_deref();
    if let Some((model, held)) = recorded(&config, options.registry.as_ref(), &store, cwd, named) {
        match held {
            // Named, the start is refused as "in use" before any model call.
            Some(session) => {
                chela_transport::feprintln!("{IN_USE}");
                (options.resume, options.continue_id) = (false, Some(session));
                options.continue_session = false;
            }
            Option::None => chela_transport::feprintln!("{}", resuming(&model, claude_ai)),
        }
        options.model = Some(model);
    }
    options
}

/// The answer to chela-tui's question about a resume, from the arguments it was given.
fn resume_report(
    config: &ChelaConfig,
    registry: Option<&Registry>,
    store: &std::path::Path,
    flags: &[String],
    claude_ai: impl Fn() -> bool,
) -> serde_json::Value {
    let value = |name: &str| {
        let at = flags.iter().rposition(|flag| flag == name)?;
        let next = flags.get(at + 1)?;
        (!next.starts_with('-')).then_some(next.as_str())
    };
    let named = value("--continue").filter(|_| !flags.iter().any(|f| f == "--resume"));
    let found = recorded(config, registry, store, value("--cwd"), named);
    let (model, held) = found.map_or((Option::None, Option::None), |(m, h)| (Some(m), h));
    let line = |model: &String| match held {
        Some(_) => IN_USE.to_string(),
        Option::None => resuming(model, &claude_ai),
    };
    let lines: Vec<_> = model.iter().map(line).collect();
    serde_json::json!({"schema": 1, "resume": model, "held": held, "notice": lines})
}

/// `chela models --choices [--json]`.
pub fn run(json: bool, resume: &[String]) -> i32 {
    let Ok(config) = ChelaConfig::load() else {
        chela_transport::feprintln!("chela: could not load model configuration");
        return 10;
    };
    let registry = registry();
    // The model picker: `--quick` lists without asking `claude`, `--all` checks every sign-in.
    let (all, quick) = (resume == ["--all"], resume == ["--quick"]);
    if !resume.is_empty() && !all && !quick {
        let store = SessionStore::default_path();
        let report = resume_report(&config, registry.as_ref(), &store, resume, claude_ai);
        return crate::write_status_json(&report);
    }
    let model = crate::resolve_model_name(registry.as_ref(), config.model());
    let open = config.model_source() == ModelSource::Default && model == config.model();
    // A person who types the command gets the real check; a start with a model set skips it.
    let ask = !quick && (open || all || !json);
    let report = report(&config, registry.as_ref(), &rows(ask));
    if json {
        return crate::write_status_json(&report);
    }
    for row in report["providers"].as_array().into_iter().flatten() {
        chela_transport::fprintln!(
            "{}: {}",
            row["id"].as_str().unwrap_or(""),
            row["state"].as_str().unwrap_or("")
        );
    }
    for line in report["notice"].as_array().into_iter().flatten() {
        chela_transport::fprintln!("{}", line.as_str().unwrap_or(""));
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUILT_IN: &str = "gpt-5.5";

    /// Every provider signed out or without a key, then `set` applied.
    fn table(set: &[(&str, State)]) -> Vec<Row> {
        PROVIDERS
            .iter()
            .map(|provider| {
                let empty = if provider.key.is_some() {
                    State::NeedsKey
                } else {
                    State::SignedOut
                };
                let state = set.iter().find(|(id, _)| *id == provider.id);
                Row {
                    provider,
                    state: state.map_or(empty, |(_, state)| *state),
                    source: "test",
                    paid: provider.key.is_some(),
                }
            })
            .collect()
    }

    fn unset(rows: &[Row]) -> Choice {
        decide(ModelSource::Default, BUILT_IN, BUILT_IN, rows)
    }

    #[test]
    fn choice_configured_wins() {
        let rows = table(&[("codex", State::Ready)]);
        // The configured value equals the built-in one: only its source tells them apart.
        let mut config = ChelaConfig::defaults_in("/nonexistent");
        let file = serde_json::json!({"model": BUILT_IN});
        config
            .apply_file(&file, std::path::Path::new("config.json"))
            .unwrap();
        let report = report(&config, Option::None, &rows);
        assert_eq!(report["decision"]["kind"], "configured");
        assert_eq!(report["notice"], serde_json::json!([]));
        assert_eq!(
            decide(ModelSource::Env, BUILT_IN, BUILT_IN, &rows),
            Choice::Configured
        );
        // The person's registry remapping the built-in name is their choice too.
        assert_eq!(
            decide(ModelSource::Default, BUILT_IN, "glm-5.2", &rows),
            Choice::Configured
        );
    }

    #[test]
    fn choice_single_signin() {
        let config = ChelaConfig::defaults_in("/nonexistent");
        for (id, model, line) in [
            ("codex", "chatgpt-codex/gpt-6.2-sol", "gpt-6.2-sol (Codex"),
            ("claude_code", "agent/sonnet", "sonnet (Claude Code"),
            ("grok", "grok-sub/grok-4.7", "grok-4.7 (Grok"),
        ] {
            let rows = table(&[(id, State::Ready), ("openai", State::Ready)]);
            let report = report(&config, Option::None, &rows);
            assert_eq!(report["decision"]["kind"], "one", "{id}");
            assert_eq!(report["decision"]["model"], model);
            assert_eq!(
                report["notice"],
                serde_json::json!([format!(
                    "chela: using {line} sign-in). Change it with /model."
                )])
            );
        }
    }

    #[test]
    fn choice_many_asks() {
        let rows = table(&[("codex", State::Ready), ("grok", State::Ready)]);
        assert_eq!(unset(&rows), Choice::Ask);
        let lines = notice(
            &Choice::Ask,
            "",
            &rows,
            "~/.chela/config.json",
            Option::None,
        )
        .join("\n");
        assert!(lines.contains("chela sol "), "{lines}");
        assert!(lines.contains("chela grok "), "{lines}");
    }

    #[test]
    fn choice_paid_default_unchanged() {
        let rows = table(&[("openai", State::Ready), ("zai", State::Ready)]);
        assert_eq!(unset(&rows), Choice::PaidDefault);
        let config = ChelaConfig::defaults_in("/nonexistent");
        let report = report(&config, Option::None, &rows);
        assert_eq!(report["decision"]["model"], BUILT_IN);
        assert_eq!(
            report["notice"],
            serde_json::json!([
                "chela: using gpt-5.5 (OpenAI, paid API key). Change it with /model."
            ])
        );
    }

    #[test]
    fn choice_paid_never_silent() {
        for id in ["opencode", "anthropic", "zai", "deepseek"] {
            assert_eq!(unset(&table(&[(id, State::Ready)])), Choice::Ask, "{id}");
        }
        // A Claude Code login by anything but claude.ai is paid like any key.
        let mut rows = table(&[("claude_code", State::Ready)]);
        rows.iter_mut().for_each(|row| row.paid = true);
        assert_eq!(unset(&rows), Choice::Ask);
        let lines = notice(&Choice::Ask, "", &rows, "c", Option::None).join("\n");
        assert!(
            lines.contains("Claude Code, signed in, not with claude.ai: may be billed"),
            "{lines}"
        );
    }

    #[test]
    fn choice_none() {
        let rows = table(&[]);
        assert_eq!(unset(&rows), Choice::None);
        let lines = notice(&Choice::None, "", &rows, "c", Option::None).join("\n");
        for needed in [
            "chela login codex",
            "chela login grok",
            "claude auth login",
            "OPENAI_API_KEY",
            "OPENCODE_API_KEY",
        ] {
            assert!(lines.contains(needed), "{needed}: {lines}");
        }
    }

    #[test]
    fn an_unfinished_check_is_named_beside_the_picked_signin() {
        let rows = table(&[("codex", State::Ready), ("claude_code", State::Unknown)]);
        let lines = notice(&Choice::One("codex"), "x/m", &rows, "c", Option::None);
        assert_eq!(
            lines,
            ["chela: using m (Codex sign-in); Claude Code could not be checked. Change it with /model."]
        );
        let rows = table(&[("openai", State::Ready), ("claude_code", State::Unknown)]);
        let lines = notice(&Choice::PaidDefault, "gpt-5.5", &rows, "c", Option::None);
        assert_eq!(
            lines,
            ["chela: using gpt-5.5 (OpenAI, paid API key); Claude Code could not be checked. Change it with /model."]
        );
        // A check nobody asked for is not one that failed.
        let mut rows = table(&[("codex", State::Ready), ("claude_code", State::Unknown)]);
        for row in &mut rows {
            if row.state == State::Unknown {
                row.source = "not_checked";
            }
        }
        let lines = notice(&Choice::One("codex"), "x/m", &rows, "c", Option::None);
        assert!(!lines[0].contains("could not"), "{lines:?}");
        // Not installed reads as signed out, and says nothing.
        let rows = table(&[("codex", State::Ready), ("claude_code", State::SignedOut)]);
        let lines = notice(&Choice::One("codex"), "x/m", &rows, "c", Option::None);
        assert_eq!(
            lines,
            ["chela: using m (Codex sign-in). Change it with /model."]
        );
    }

    #[test]
    fn a_resume_takes_only_a_model_shaped_record_under_the_default() {
        let dir = std::env::temp_dir().join(format!("chela-815-res-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("sessions.db");
        let cwd = dir.canonicalize().unwrap();
        let cwd = cwd.to_str().unwrap();
        let config = ChelaConfig::defaults_in("/nonexistent");
        let mut set = ChelaConfig::defaults_in("/nonexistent");
        let file = serde_json::json!({"model": config.model()});
        set.apply_file(&file, std::path::Path::new("config.json"))
            .unwrap();
        for (record, taken) in [
            ("chatgpt-codex/gpt-6.2-sol", true),
            ("agent/sonnet", true),
            (config.model(), true),
            ("claude-x/--help", false),
            ("chela/agent/--help", false),
            ("--sandbox", false),
            ("gpt-5 x", false),
            ("(custom)", false),
        ] {
            std::fs::remove_file(&store).ok();
            drop(SessionStore::open_or_create(&store, record, cwd).unwrap());
            let got = recorded(&config, Option::None, &store, Some(cwd), Option::None).map(|f| f.0);
            assert_eq!(got.as_deref(), taken.then_some(record), "{record}");
            assert_eq!(
                recorded(&set, Option::None, &store, Some(cwd), Option::None),
                Option::None
            );
        }
        // The registry's alias decides what runs, so it decides what the line says.
        let alias = |name: &str, to: &str| {
            format!("  {name}: {{provider: anthropic, model: {to}, auth: subscription-oauth}}\n")
        };
        let aliases = |list: String| {
            chela_providers::model_registry::parse(&format!(
                "version: 1\naliases:\n{list}fallbacks: {{}}\nplatform_defaults: {{}}\n"
            ))
            .unwrap()
        };
        let once = aliases(alias("myalias", "claude-sonnet-5"));
        let twice = aliases(alias("myalias", "gpt-5") + &alias("gpt-5", "claude-sonnet-5"));
        for (record, registry, want) in [
            ("chela/agent/opus", Option::None, Some("agent/opus")),
            ("myalias", Some(&once), Some("claude-sonnet-5")),
            ("myalias", Some(&twice), Option::None),
        ] {
            std::fs::remove_file(&store).ok();
            drop(SessionStore::open_or_create(&store, record, cwd).unwrap());
            let got = recorded(&config, registry, &store, Some(cwd), Option::None).map(|f| f.0);
            assert_eq!(got.as_deref(), want, "{record}");
        }
        std::fs::remove_file(&store).ok();
        drop(SessionStore::open_or_create(&store, "agent/opus", cwd).unwrap());
        let flags = ["--cwd", cwd, "--continue"].map(String::from);
        let report = resume_report(&config, Option::None, &store, &flags, || true);
        assert_eq!(report["resume"], "agent/opus");
        assert_eq!(
            report["notice"][0],
            "chela: resuming on agent/opus. Change it with /model."
        );
        // Held by another process (here: the store still open): said, with its id.
        let held = SessionStore::open_or_create(&store, "agent/opus", cwd).unwrap();
        let report = resume_report(&config, Option::None, &store, &flags, || true);
        assert_eq!(report["held"], held.session_id());
        assert_eq!(report["notice"], serde_json::json!([IN_USE]));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_resume_line_says_when_it_may_cost_money() {
        let line = |model: &str, claude: bool| resuming(model, || claude);
        for model in [
            "gpt-5.5",
            "claude-sonnet-5",
            "glm-5.2",
            "deepseek-chat",
            "opencode/claude-opus-5",
        ] {
            let said = line(model, true);
            let want = format!("on {model}. This may use a paid API key.");
            assert!(said.contains(&want), "{said}");
        }
        for model in [
            "chatgpt-codex/gpt-6.2-sol",
            "grok-sub/grok-4.7",
            "agent/opus",
        ] {
            assert_eq!(
                line(model, true),
                format!("chela: resuming on {model}. Change it with /model.")
            );
        }
        assert!(line("agent/opus", false).contains("It may be billed"));
    }

    #[test]
    fn choice_expired_not_used() {
        let lapsed = |refresh_token: &str| CodexAuth {
            access_token: "fake".into(),
            refresh_token: refresh_token.into(),
            expires_at: 1,
            account_id: "fake".into(),
        };
        // Codex and grok both read their store through this.
        assert_eq!(store_state(Ok(Some(lapsed("")))).0, State::Expired);
        assert_eq!(store_state(Ok(Some(lapsed("fake")))).0, State::Ready);
        let unreadable = ApiError::Auth("fake".into());
        assert_eq!(store_state(Err(unreadable)).0, State::Unknown);
        for state in [State::Expired, State::Unknown] {
            let rows = table(&[("codex", state)]);
            assert_eq!(unset(&rows), Choice::None, "{state:?}");
            let lines = notice(&Choice::None, "", &rows, "c", Option::None).join("\n");
            assert!(lines.contains("Codex: sign-in "), "{lines}");
            assert!(lines.contains("no usable sign-in"), "{lines}");
            // It does not make a second sign-in of the one that works.
            let rows = table(&[("codex", state), ("grok", State::Ready)]);
            assert_eq!(unset(&rows), Choice::One("grok"));
        }
    }

    #[test]
    fn a_model_id_is_checked_and_each_way_out_is_named() {
        for id in PROVIDERS.iter().flat_map(|p| p.models).map(|m| m.0) {
            assert!(is_model_id(id, Option::None), "{id}");
        }
        for id in ["", "a b", "--help", "agent/--x", "(custom)", "m;rm", "sol"] {
            assert!(!is_model_id(id, Option::None), "{id:?}");
        }
        let of = |id: &str| PROVIDERS.iter().find(|p| p.id == id).unwrap();
        assert_eq!(fix(of("codex"), State::Expired), "chela login codex");
        assert_eq!(fix(of("openai"), State::Ready), "/model gpt-<name>");
        assert_eq!(
            fix(of("openai"), State::NeedsKey),
            "set OPENAI_API_KEY, then start again"
        );
    }

    #[test]
    fn piped_start_unchanged() {
        let args = |list: &[&str]| list.iter().map(|a| a.to_string()).collect::<Vec<_>>();
        let unread = || -> Option<Registry> { panic!("the registry is not read") };
        assert_eq!(expand_with(args(&["sol"]), false, unread), args(&["sol"]));
        for (stdin_tty, stdout_tty) in [(false, true), (true, false), (false, false)] {
            assert_eq!(
                expand_short(args(&["sol"]), stdin_tty, stdout_tty),
                args(&["sol"])
            );
        }
    }

    #[test]
    fn short_names_expand_only_as_the_single_first_word() {
        let args = |list: &[&str]| list.iter().map(|a| a.to_string()).collect::<Vec<_>>();
        let expand = |list: &[&str]| expand_with(args(list), true, || Option::None);
        assert_eq!(
            expand(&["sol"]),
            args(&["--model", "chatgpt-codex/gpt-6.2-sol"])
        );
        assert_eq!(
            expand(&["opus", "--sandbox", "read-only"]),
            args(&["--model", "agent/opus", "--sandbox", "read-only"])
        );
        for option in [
            &["--fallback", "gpt-5.5"][..],
            &["--trusted-path", "/tmp"],
            &["--auth", "api-key"],
            &["--max-iterations", "3"],
            &["-p", "x"],
        ] {
            let given: Vec<_> = [&["sol"][..], option].concat();
            let got = expand(&given);
            assert_eq!(
                got[..2],
                args(&["--model", "chatgpt-codex/gpt-6.2-sol"]),
                "{option:?}"
            );
            assert_eq!(got[2..], args(option), "{option:?}");
        }
        for kept in [
            &["sol", "now"][..],
            &["sol", "--model=m"],
            &["sol", "--model", "m"],
            &["-p", "sol"],
            &["doctor"],
            &[],
        ] {
            assert_eq!(expand(kept), args(kept), "{kept:?}");
        }
    }

    #[test]
    fn an_aliased_short_name_is_listed_by_its_model_id() {
        let alias = "{provider: openai-codex, model: gpt-5.4-mini, auth: subscription-oauth}";
        let yaml = format!(
            "version: 1\naliases:\n  sol: {alias}\n  opus: {alias}\nfallbacks: {{}}\nplatform_defaults: {{}}\n"
        );
        let path = std::env::temp_dir().join(format!("chela-815-list-{}.yaml", std::process::id()));
        std::fs::write(&path, yaml).unwrap();
        let registry = model_registry::load(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let rows = table(&[("codex", State::Ready), ("claude_code", State::Ready)]);
        let config = ChelaConfig::defaults_in("/nonexistent");
        let report = report(&config, Some(&registry), &rows);
        let lines = report["notice"].to_string();
        assert!(
            lines.contains("chela --model chatgpt-codex/gpt-6.2-sol "),
            "{lines}"
        );
        assert!(!lines.contains("chela sol"), "{lines}");
        assert!(lines.contains("chela sonnet "), "{lines}");
        assert!(
            lines.contains("(also: chela --model agent/opus, haiku)"),
            "{lines}"
        );
    }

    #[test]
    fn a_registry_alias_wins_over_a_short_name() {
        let yaml = "version: 1\naliases:\n  sol: {provider: openai-codex, model: gpt-5.4-mini, auth: subscription-oauth}\nfallbacks: {}\nplatform_defaults: {}\n";
        let path = std::env::temp_dir().join(format!("chela-815-{}.yaml", std::process::id()));
        std::fs::write(&path, yaml).unwrap();
        let registry = model_registry::load(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(short_model("sol", Some(&registry)).as_deref(), Some("sol"));
        assert_eq!(
            expand_with(vec!["sol".into()], true, || Some(registry)),
            ["--model", "sol"]
        );
    }

    #[test]
    fn no_short_name_is_a_command() {
        for (_, short) in PROVIDERS.iter().flat_map(|provider| provider.models) {
            let typed = [short.to_string()];
            let parsed = crate::Cli::parse_with_arm(&typed, &mut Option::None, |_, _| Ok(()));
            assert!(
                matches!(&parsed, Err(m) if m.starts_with(terminal_ux::UNRECOGNISED)),
                "{short}"
            );
        }
    }
}
