//! `chela skills list|enable|disable` (chela#45): the per-name switch kept in the
//! `disabled_skills` key of config.json. Skill files are never edited. Every failure is one
//! fixed stderr line (and `{"ok":false,"error":CODE}` with `--json`): never a path, a
//! description or skill text.
use crate::mcp_cli::{edit_config, read_config};
use chela_kernel::config::default_home;
use chela_kernel::{skills::valid_skill_name, SkillRegistry, BUILTIN_NAMES};
use serde_json::{json, Value};
use std::collections::BTreeSet;

const USAGE: &str =
    "Usage: chela skills list [--json] | enable NAME [--json] | disable NAME [--json]";
type Failure = (u8, &'static str);

pub(super) fn run(args: &[String]) -> u8 {
    let as_json = args.iter().any(|a| a == "--json");
    match command(&args.iter().map(String::as_str).collect::<Vec<_>>()) {
        Ok(()) => 0,
        Err((code, error)) => {
            if as_json {
                println!("{}", json!({"ok": false, "error": error}));
            }
            eprintln!("chela skills: {error}");
            if error == "usage" {
                eprintln!("{USAGE}");
            }
            code
        }
    }
}

fn command(args: &[&str]) -> Result<(), Failure> {
    match args {
        ["--help" | "-h"] => println!("{USAGE}"),
        ["list"] => list(false)?,
        ["list", "--json"] => list(true)?,
        [verb @ ("enable" | "disable"), name] => toggle(name, *verb == "enable", false)?,
        [verb @ ("enable" | "disable"), name, "--json"] => toggle(name, *verb == "enable", true)?,
        _ => return Err((2, "usage")),
    }
    Ok(())
}

/// Maps the config editor's failure to a code: a rejected document is `invalid_config`.
fn classify((code, message): (u8, String)) -> Failure {
    match (code, message.as_str()) {
        (1, _) => (1, "not_found"),
        (2, _) => (3, "invalid_config"),
        (_, m) if m.starts_with("config.json is locked") => (3, "config_locked"),
        (_, m) if m.starts_with("config.json changed during edit") => (3, "config_changed"),
        _ => (3, "io_error"),
    }
}

fn discover() -> Result<SkillRegistry, Failure> {
    let cwd = std::env::current_dir().map_err(|_| (3, "cwd_unresolved"))?;
    // Discovery warns about an unreadable path on stderr; this command never prints a path.
    // SAFETY: dup/dup2/close on descriptor 2 and descriptors this function opened and closes.
    let (saved, null) = unsafe {
        (
            libc::dup(2),
            libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY),
        )
    };
    if saved >= 0 && null >= 0 {
        unsafe { libc::dup2(null, 2) };
    }
    let registry = SkillRegistry::discover(&cwd);
    for fd in [saved, null] {
        if fd >= 0 {
            if fd == saved {
                unsafe { libc::dup2(saved, 2) };
            }
            unsafe { libc::close(fd) };
        }
    }
    Ok(registry)
}

fn list(as_json: bool) -> Result<(), Failure> {
    let home = default_home().map_err(|_| (3, "home_unresolved"))?;
    let disabled = read_config(&home)
        .map_err(classify)?
        .disabled_skills()
        .clone();
    let registry = discover()?;
    let redactor = redactor();
    let (mut hidden, mut text_left) = (0, crate::START_TEXT_BUDGET);
    let names = registry.skill_names();
    let mut skills = Vec::new();
    for name in &names {
        if !valid_skill_name(name) || !crate::start_name(&redactor, name) {
            hidden += 1;
            continue;
        }
        let def = registry.get(name).expect("listed name");
        skills.push(json!({
            "name": name,
            "source": def.source.as_str(),
            "location": if def.dir_depth == 0 { "cwd" } else { "parent" },
            "enabled": !disabled.contains(*name),
            "description": crate::start_line_within(&redactor, &def.description, &mut text_left),
        }));
    }
    let truncated = skills.len() > crate::START_SKILLS_MAX;
    skills.truncate(crate::START_SKILLS_MAX);
    let mut unknown = Vec::new();
    for name in disabled.iter().filter(|n| registry.get(n).is_none()) {
        if crate::start_name(&redactor, name) {
            unknown.push(name.as_str());
        } else {
            hidden += 1;
        }
    }
    let builtins: Vec<Value> = BUILTIN_NAMES
        .iter()
        .map(|name| json!({"name": name, "enabled": !disabled.contains(*name)}))
        .collect();
    if as_json {
        println!(
            "{}",
            json!({"scope": "global", "skills": skills, "builtins": builtins,
                   "disabled_unknown": unknown, "hidden": hidden, "truncated": truncated})
        );
    } else {
        for row in &skills {
            let state = if row["enabled"] == true {
                "enabled"
            } else {
                "disabled"
            };
            println!(
                "{} {state} {} {}",
                row["name"].as_str().unwrap_or(""),
                row["source"].as_str().unwrap_or(""),
                row["location"].as_str().unwrap_or("")
            );
        }
        for row in &builtins {
            let state = if row["enabled"] == true {
                "enabled"
            } else {
                "disabled"
            };
            println!("{} {state} builtin", row["name"].as_str().unwrap_or(""));
        }
        for name in unknown {
            println!("{name} disabled (not found here)");
        }
    }
    Ok(())
}

fn redactor() -> chela_context::redactor::SecretRedactor {
    chela_kernel::secrets::load_secrets(None).map_or_else(
        |_| chela_kernel::secrets::redactor_with_env(&<_>::default(), std::env::vars_os()),
        |loaded| loaded.redactor,
    )
}

fn toggle(name: &str, enable: bool, as_json: bool) -> Result<(), Failure> {
    if !valid_skill_name(name) || !crate::start_name(&redactor(), name) {
        return Err((2, "invalid_name"));
    }
    if BUILTIN_NAMES.contains(&name) {
        return Err((1, "not_toggleable"));
    }
    let home = default_home().map_err(|_| (3, "home_unresolved"))?;
    let found = discover()?.get(name).is_some();
    if !enable && !found {
        return Err((1, "not_found"));
    }
    let changed = edit_config(&home, |object| {
        let mut names: BTreeSet<String> = match object.get("disabled_skills") {
            None | Some(Value::Null) => BTreeSet::new(),
            Some(Value::Array(items)) => items
                .iter()
                .map(|item| item.as_str().map(str::to_owned))
                .collect::<Option<_>>()
                .ok_or_else(|| (2, String::new()))?,
            Some(_) => return Err((2, String::new())),
        };
        let changed = if enable {
            if !names.remove(name) {
                return if found {
                    Ok(false)
                } else {
                    Err((1, String::new()))
                };
            }
            true
        } else {
            names.insert(name.to_owned())
        };
        if changed && names.is_empty() {
            object.remove("disabled_skills");
        } else if changed {
            object.insert("disabled_skills".into(), json!(names));
        }
        Ok(changed)
    })
    .map_err(classify)?;
    if as_json {
        println!(
            "{}",
            json!({"name": name, "enabled": enable, "changed": changed})
        );
    } else {
        println!("{} {name}", if enable { "enabled" } else { "disabled" });
    }
    Ok(())
}
