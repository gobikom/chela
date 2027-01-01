//! `chela skills` (chela#45): manage project skills and the per-name switch kept in the
//! `disabled_skills` key of config.json. Every failure is one
//! fixed stderr line (and `{"ok":false,"error":CODE}` with `--json`): never a path, a
//! description or skill text.
use crate::mcp_cli::{edit_config, read_config, CHANGED, LOCKED};
use chela_kernel::config::default_home;
use chela_kernel::{skills::valid_skill_name, SkillRegistry, BUILTIN_NAMES};
use serde_json::{json, Value};
use std::collections::BTreeSet;

#[cfg(unix)]
mod draft;
#[cfg(unix)]
mod import;

const USAGE: &str = "Usage: chela skills list [--json] | enable NAME [--json] | disable NAME [--json] | import <dir|file.md> [--name NAME] [--replace] [--json] | create NAME [--from-last-task] [--json]";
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
        #[cfg(unix)]
        ["import", rest @ ..] => import::run(rest)?,
        #[cfg(unix)]
        ["create", name] => create(name, false, false)?,
        #[cfg(unix)]
        ["create", name, "--json"] => create(name, false, true)?,
        #[cfg(unix)]
        ["create", name, "--from-last-task"] => create(name, true, false)?,
        #[cfg(unix)]
        ["create", name, "--from-last-task", "--json"]
        | ["create", name, "--json", "--from-last-task"] => create(name, true, true)?,
        _ => return Err((2, "usage")),
    }
    Ok(())
}

/// Maps the config editor's failure to a code: a rejected document is `invalid_config`; the
/// mutation's own refusals (code 1) name themselves.
fn classify((code, message): (u8, String)) -> Failure {
    match (code, message.as_str()) {
        (1, "not_toggleable") => (1, "not_toggleable"),
        (1, "too_many") => (1, "too_many"),
        (1, _) => (1, "not_found"),
        (2, _) => (3, "invalid_config"),
        (_, LOCKED) => (3, "config_locked"),
        (_, CHANGED) => (3, "config_changed"),
        _ => (3, "io_error"),
    }
}

fn discover() -> Result<SkillRegistry, Failure> {
    let cwd = std::env::current_dir().map_err(|_| (3, "cwd_unresolved"))?;
    // Discovery warns about an unreadable path; this command never prints a path.
    Ok(SkillRegistry::discover_with(&cwd, &mut |_| {}))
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
    for name in disabled
        .iter()
        .filter(|n| registry.get(n).is_none() && !BUILTIN_NAMES.contains(&n.as_str()))
    {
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

#[cfg(unix)]
fn create(name: &str, from_last_task: bool, as_json: bool) -> Result<(), Failure> {
    if name.starts_with('-') {
        return Err((2, "usage"));
    }
    import::validate_name(name)?;
    let home = default_home().map_err(|_| (3, "home_unresolved"))?;
    let cwd = std::env::current_dir().map_err(|_| (3, "cwd_unresolved"))?;
    let target = import::Target::check(&cwd, name, false)?;
    let enabled = if from_last_task {
        draft::write(&home, &cwd, name, target)?;
        false
    } else {
        let enabled = !read_config(&home)
            .map_err(classify)?
            .disabled_skills()
            .contains(name);
        let text = starter(name);
        target.write(|dir| import::write_file(&dir.join("SKILL.md"), text.as_bytes()))?;
        enabled
    };
    if as_json {
        let mut result = json!({"name": name, "location": "cwd", "enabled": enabled});
        if from_last_task {
            result["from_last_task"] = json!(true);
        }
        println!("{result}");
    } else if from_last_task {
        println!("Created a disabled draft. Read and edit .claude/skills/{name}/SKILL.md, then run `chela skills enable {name}`.\nIt contains text from the earlier request; check it before committing.");
    } else {
        println!("created {name}");
        if !enabled {
            println!("{name} is disabled; chela skills enable {name} turns it on");
        }
    }
    Ok(())
}

#[cfg(unix)]
fn starter(name: &str) -> String {
    format!(
        "---\nname: \"{name}\"\ndescription: Replace this with a short description of the skill.\n---\n\n\
         ## When to use\n\nDescribe when this skill helps.\n\n\
         ## Steps\n\n1. Write the first step here.\n\n\
         ## Checks\n\nDescribe how to tell the work is done.\n"
    )
}

fn redactor() -> chela_context::redactor::SecretRedactor {
    chela_kernel::secrets::load_secrets(None).map_or_else(
        |_| chela_kernel::secrets::redactor_with_env(&<_>::default(), std::env::vars_os()),
        |loaded| loaded.redactor,
    )
}

fn toggle(name: &str, enable: bool, as_json: bool) -> Result<(), Failure> {
    if name.starts_with('-') {
        return Err((2, "usage"));
    }
    if !valid_skill_name(name) || !crate::start_name(&redactor(), name) {
        return Err((2, "invalid_name"));
    }
    // A built-in is never switched off here; a stale entry for one (a hand edit) can be cleaned.
    let builtin = BUILTIN_NAMES.contains(&name);
    if builtin && !enable {
        return Err((1, "not_toggleable"));
    }
    let home = default_home().map_err(|_| (3, "home_unresolved"))?;
    let found = !builtin && discover()?.get(name).is_some();
    if !enable && !found {
        return Err((1, "not_found"));
    }
    // An enable of a name that is neither listed nor a skill here is refused before the lock is
    // taken, so a refusal creates no CHELA_HOME and leaves no lock file behind.
    if enable
        && (builtin || !found)
        && !read_config(&home)
            .map_err(classify)?
            .disabled_skills()
            .contains(name)
    {
        return Err((
            1,
            if builtin {
                "not_toggleable"
            } else {
                "not_found"
            },
        ));
    }
    let changed = edit_config(&home, |object| {
        let changed = set_disabled(object, name, !enable)?;
        if enable && !changed {
            return match (builtin, found) {
                (true, _) => Err((1, "not_toggleable".into())),
                (_, true) => Ok(false),
                _ => Err((1, String::new())),
            };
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

fn set_disabled(
    object: &mut serde_json::Map<String, Value>,
    name: &str,
    disabled: bool,
) -> Result<bool, (u8, String)> {
    let mut names: BTreeSet<String> = match object.get("disabled_skills") {
        None | Some(Value::Null) => BTreeSet::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_owned))
            .collect::<Option<_>>()
            .ok_or_else(|| (2, String::new()))?,
        Some(_) => return Err((2, String::new())),
    };
    let changed = if !disabled {
        names.remove(name)
    } else if names.len() >= 256 && !names.contains(name) {
        return Err((1, "too_many".into()));
    } else {
        names.insert(name.to_owned())
    };
    if changed && names.is_empty() {
        object.remove("disabled_skills");
    } else if changed {
        object.insert("disabled_skills".into(), json!(names));
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editor_failures_map_to_codes() {
        let failure = |code, message: &str| classify((code, message.to_string()));
        assert_eq!(failure(3, LOCKED), (3, "config_locked"));
        assert_eq!(failure(3, CHANGED), (3, "config_changed"));
        assert_eq!(failure(3, "config.json: cannot sync: x"), (3, "io_error"));
        assert_eq!(
            failure(2, "config.json: invalid JSON"),
            (3, "invalid_config")
        );
        assert_eq!(failure(1, ""), (1, "not_found"));
        assert_eq!(failure(1, "too_many"), (1, "too_many"));
    }

    /// The real editor's own message for a swap between read and commit reaches `config_changed`.
    #[test]
    fn a_config_swapped_during_the_edit_is_config_changed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(&path, b"{}").unwrap();
        let swap = || std::fs::write(&path, b"{\"other\":1}").unwrap();
        let failure = crate::mcp_cli::edit_config_hooked(dir.path(), true, swap, |object| {
            object.insert("disabled_skills".into(), json!(["a"]));
            Ok(true)
        })
        .unwrap_err();
        assert_eq!(classify(failure), (3, "config_changed"));
    }
}
