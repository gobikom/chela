//! chela#815: a start with no model chosen asks chela which sign-in to use, and `chela-tui sol`
//! turns a short name into `--model`. Only the terminal UI path reaches this.

use std::time::Duration;

use serde_json::Value;

/// The person already chose what runs.
const CHOSEN: [&str; 6] = [
    "--model",
    "--model-registry",
    "--auth",
    "--attach",
    "--session-dir",
    "--sessions",
];
const NOT_CHECKED: &str = "chela: could not check sign-ins; using your set model, else the \
                           built-in one, which may use a paid API key.";

/// What the person is told before or as the chat starts.
#[derive(Debug, PartialEq)]
pub enum Told {
    Nothing,
    Row(String),
    /// A person must choose: the list to pick from, or these lines where it cannot be drawn.
    Pick(Vec<String>),
    /// No chat: these lines, then exit.
    Stop(Vec<String>),
}

pub fn choose(bin: &str, extra: &mut Vec<String>) -> Told {
    choose_with(extra, |resume| {
        let mut args = vec!["models", "--choices", "--json"];
        args.extend(resume.iter().map(String::as_str));
        let (status, out) = crate::bounded_output(bin, &args, Duration::from_secs(3), 16 * 1024)?;
        let report: Value = serde_json::from_slice(&out).ok()?;
        (status == Some(0) && report["schema"] == 1).then_some(report)
    })
}

fn short_id<'a>(report: &'a Value, word: &str) -> Option<&'a str> {
    let providers = report["providers"].as_array()?;
    let mut models = providers.iter().filter_map(|p| p["models"].as_array());
    let found = models.find_map(|list| list.iter().find(|m| m["short"] == word))?;
    found["id"].as_str()
}

fn choose_with(extra: &mut Vec<String>, ask: impl FnOnce(&[String]) -> Option<Value>) -> Told {
    let has = |args: &[String], flags: &[&str]| {
        args.iter()
            .any(|a| flags.contains(&a.split('=').next().unwrap_or(a)))
    };
    // A bare first word is a short name or chela's to refuse: never a reason to pick.
    if let Some((word, rest)) = extra.split_first().filter(|(w, _)| !w.starts_with('-')) {
        let options =
            rest.first().is_none_or(|next| next.starts_with('-')) && !has(rest, &["--model"]);
        if options {
            if let Some(model) = ask(&[]).and_then(|r| short_id(&r, word).map(str::to_owned)) {
                extra.splice(..1, ["--model".to_string(), model]);
            }
        }
        return Told::Nothing;
    }
    if has(extra, &CHOSEN) {
        return Told::Nothing;
    }
    if has(extra, &["--resume", "--continue"]) {
        // Anything but a recorded model leaves the resume as it was.
        let stored = !has(extra, &["--no-persist"]);
        let report = stored.then(|| ask(extra)).flatten().unwrap_or_default();
        return match (report["resume"].as_str(), report["notice"][0].as_str()) {
            (Some(model), Some(line)) => {
                match report["held"].as_str() {
                    // Named, so chela says it is in use rather than start another or ask a key.
                    Some(held) => restart_args(extra, model, Some(held)),
                    None => extra.extend(["--model".to_string(), model.to_string()]),
                }
                Told::Row(line.to_string())
            }
            _ => Told::Nothing,
        };
    }
    let Some(report) = ask(&[]) else {
        return Told::Row(NOT_CHECKED.into());
    };
    let lines: Vec<String> = report["notice"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|l| l.as_str().map(str::to_owned))
        .collect();
    // A short name that is no option's value would reach chela as a stray word.
    let mut words = extra.iter().enumerate().filter(|(at, word)| {
        let option = |arg: &String| arg.starts_with('-') && !arg.contains('=');
        let value = at
            .checked_sub(1)
            .is_some_and(|before| option(&extra[before]));
        !value && short_id(&report, word).is_some()
    });
    if let Some((_, word)) = words.next() {
        return Told::Stop(vec![format!(
            "chela-tui: the model name must be the first word: chela-tui {word} [options]"
        )]);
    }
    let row = || lines.first().cloned().map_or(Told::Nothing, Told::Row);
    match (
        report["decision"]["kind"].as_str(),
        report["decision"]["model"].as_str(),
    ) {
        (Some("configured"), _) => Told::Nothing,
        (Some("paid_default"), _) => row(),
        (Some("one"), Some(model)) => {
            extra.extend(["--model".to_string(), model.to_string()]);
            row()
        }
        (Some("ask" | "none"), _) => Told::Pick(lines),
        _ => Told::Row(NOT_CHECKED.into()),
    }
}

/// `extra` for the same chat on `model`: with `session`, that one is continued.
pub fn restart_args(extra: &mut Vec<String>, model: &str, session: Option<&str>) {
    let mut old = std::mem::take(extra).into_iter().peekable();
    while let Some(arg) = old.next() {
        let (flag, joined) = arg
            .split_once('=')
            .map_or((arg.as_str(), false), |a| (a.0, true));
        if flag == "--model" {
            old.next_if(|_| !joined);
        } else if session.is_some() && matches!(flag, "--continue" | "--resume") {
            old.next_if(|value| !joined && !value.starts_with('-'));
        } else {
            extra.push(arg);
        }
    }
    extra.extend(["--model".to_string(), model.to_string()]);
    if let Some(session) = session {
        extra.extend(["--continue".to_string(), session.to_string()]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|a| a.to_string()).collect()
    }

    fn report(kind: &str) -> Value {
        json!({
            "schema": 1,
            "decision": {"kind": kind, "model": "chatgpt-codex/gpt-6.2-sol"},
            "providers": [{"models": [{"id": "agent/opus", "short": "opus"}]}],
            "notice": ["first", "second"],
        })
    }

    fn run(list: &[&str], answer: Option<Value>) -> (Told, Vec<String>) {
        let mut extra = args(list);
        let told = choose_with(&mut extra, |_| answer);
        (told, extra)
    }

    #[test]
    fn a_resume_takes_the_recorded_model_or_changes_nothing() {
        let answer = json!({
            "schema": 1,
            "resume": "agent/opus",
            "notice": ["resuming"],
        });
        let mut extra = args(&["--cwd", "d", "--continue", "abc"]);
        let told = choose_with(&mut extra, |flags| {
            assert_eq!(flags, args(&["--cwd", "d", "--continue", "abc"]));
            Some(answer)
        });
        assert_eq!(told, Told::Row("resuming".into()));
        assert_eq!(
            extra,
            args(&["--cwd", "d", "--continue", "abc", "--model", "agent/opus"])
        );
        for answer in [None, Some(report("configured")), Some(report("ask"))] {
            let kept = args(&["--resume"]);
            assert_eq!(run(&["--resume"], answer), (Told::Nothing, kept));
        }
    }

    #[test]
    fn a_held_session_is_named_so_chela_says_it_is_in_use() {
        let answer = json!({"resume": "agent/opus", "held": "s1", "notice": ["in use"]});
        for list in [&["--resume"][..], &["--continue", "s1"], &["--resume=s1"]] {
            let (told, extra) = run(list, Some(answer.clone()));
            assert_eq!(told, Told::Row("in use".into()));
            assert_eq!(extra, args(&["--model", "agent/opus", "--continue", "s1"]));
        }
    }

    #[test]
    fn a_restart_keeps_the_options_and_continues_the_session() {
        let mut extra = args(&["--model", "a", "--cwd", "d", "--resume", "--model=b"]);
        restart_args(&mut extra, "c", Some("s1"));
        assert_eq!(
            extra,
            args(&["--cwd", "d", "--model", "c", "--continue", "s1"])
        );
        // With no session file, the chat named at start stays named.
        restart_args(&mut extra, "d", None);
        assert_eq!(
            extra,
            args(&["--cwd", "d", "--continue", "s1", "--model", "d"])
        );
    }

    #[test]
    fn a_resume_without_a_store_asks_nothing() {
        let mut extra = args(&["--continue", "--no-persist"]);
        let told = choose_with(&mut extra, |_| panic!("asked"));
        assert_eq!((told, extra.len()), (Told::Nothing, 2));
    }

    #[test]
    fn a_short_name_that_is_not_first_is_a_usage_error() {
        for kind in ["ask", "configured"] {
            let (told, _) = run(&["--sandbox", "read-only", "opus"], Some(report(kind)));
            assert!(
                matches!(&told, Told::Stop(l) if l[0].contains("must be the first word")),
                "{told:?}"
            );
        }
        // Another option's value is not a short name asked for.
        for list in [
            ["--cwd", "opus"],
            ["--fallback", "opus"],
            ["--fallback", "sonnet"],
            ["--trusted-path", "haiku"],
        ] {
            let mut answer = report("configured");
            answer["providers"][0]["models"] = json!([
                {"id": "agent/opus", "short": "opus"},
                {"id": "agent/sonnet", "short": "sonnet"},
                {"id": "agent/haiku", "short": "haiku"},
            ]);
            assert_eq!(run(&list, Some(answer)).0, Told::Nothing, "{list:?}");
        }
    }

    #[test]
    fn choice_flag_wins() {
        for chosen in [
            &["--model", "X"][..],
            &["--model=X"],
            &["--cwd", "d", "--model", "X"],
            &["--auth", "subscription"],
        ] {
            let mut extra = args(chosen);
            let told = choose_with(&mut extra, |_| panic!("asked for {chosen:?}"));
            assert_eq!((told, extra), (Told::Nothing, args(chosen)));
        }
    }

    #[test]
    fn one_signin_appends_the_model_and_says_so() {
        let (told, extra) = run(&["--cwd", "d"], Some(report("one")));
        assert_eq!(told, Told::Row("first".into()));
        assert_eq!(
            extra,
            args(&["--cwd", "d", "--model", "chatgpt-codex/gpt-6.2-sol"])
        );
    }

    #[test]
    fn the_other_decisions_never_add_a_model() {
        let pick = Told::Pick(args(&["first", "second"]));
        for (kind, want) in [
            ("configured", Told::Nothing),
            ("paid_default", Told::Row("first".into())),
            ("ask", pick),
            ("none", Told::Pick(args(&["first", "second"]))),
            ("later", Told::Row(NOT_CHECKED.into())),
        ] {
            assert_eq!(run(&[], Some(report(kind))), (want, vec![]), "{kind}");
        }
        assert_eq!(run(&[], None), (Told::Row(NOT_CHECKED.into()), vec![]));
    }

    #[test]
    fn a_short_name_becomes_the_model() {
        let (told, extra) = run(&["opus", "--sandbox", "read-only"], Some(report("ask")));
        assert_eq!(told, Told::Nothing);
        assert_eq!(
            extra,
            args(&["--model", "agent/opus", "--sandbox", "read-only"])
        );
        for option in ["--fallback", "--trusted-path", "--auth", "--max-iterations"] {
            let (_, extra) = run(&["opus", option, "x"], Some(report("ask")));
            assert_eq!(extra, args(&["--model", "agent/opus", option, "x"]));
        }
        for kept in [&["word"][..], &["opus", "again"], &["opus", "--model", "m"]] {
            let got = run(kept, Some(report("one")));
            assert_eq!(got, (Told::Nothing, args(kept)), "{kept:?}");
        }
    }
}
