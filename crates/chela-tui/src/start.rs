//! chela#815: a start with no model chosen asks chela which sign-in to use, and `chela-tui sol`
//! turns a short name into `--model`. Only the terminal UI path reaches this.

use std::time::Duration;

use serde_json::Value;

/// The person already chose what runs, or resumes a session whose model stays as it is.
const CHOSEN: [&str; 8] = [
    "--model",
    "--model-registry",
    "--auth",
    "--resume",
    "--continue",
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
    /// No chat: these lines, then exit.
    Stop(Vec<String>),
}

pub fn choose(bin: &str, extra: &mut Vec<String>) -> Told {
    choose_with(extra, || {
        let args = ["models", "--choices", "--json"];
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

fn choose_with(extra: &mut Vec<String>, ask: impl FnOnce() -> Option<Value>) -> Told {
    let has = |args: &[String], flags: &[&str]| {
        args.iter()
            .any(|a| flags.contains(&a.split('=').next().unwrap_or(a)))
    };
    // A bare first word is a short name or chela's to refuse: never a reason to pick.
    if let Some((word, rest)) = extra.split_first().filter(|(w, _)| !w.starts_with('-')) {
        let options = rest.chunks(2).all(|pair| {
            matches!(pair[0].as_str(), "--cwd" | "--sandbox" | "--policy") && pair.len() == 2
        });
        if options {
            if let Some(model) = ask().and_then(|r| short_id(&r, word).map(str::to_owned)) {
                extra.splice(..1, ["--model".to_string(), model]);
            }
        }
        return Told::Nothing;
    }
    if has(extra, &CHOSEN) {
        return Told::Nothing;
    }
    let Some(report) = ask() else {
        return Told::Row(NOT_CHECKED.into());
    };
    let lines: Vec<String> = report["notice"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|l| l.as_str().map(str::to_owned))
        .collect();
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
        (Some("ask" | "none"), _) => Told::Stop(lines),
        _ => Told::Row(NOT_CHECKED.into()),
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
        let told = choose_with(&mut extra, || answer);
        (told, extra)
    }

    #[test]
    fn choice_flag_wins() {
        for chosen in [
            &["--model", "X"][..],
            &["--model=X"],
            &["--cwd", "d", "--model", "X"],
            &["--resume"],
            &["--continue", "abc"],
            &["--auth", "subscription"],
        ] {
            let mut extra = args(chosen);
            let told = choose_with(&mut extra, || panic!("asked for {chosen:?}"));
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
        let stop = Told::Stop(args(&["first", "second"]));
        for (kind, want) in [
            ("configured", Told::Nothing),
            ("paid_default", Told::Row("first".into())),
            ("ask", stop),
            ("none", Told::Stop(args(&["first", "second"]))),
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
        for kept in [&["word"][..], &["opus", "again"], &["opus", "--model", "m"]] {
            let got = run(kept, Some(report("one")));
            assert_eq!(got, (Told::Nothing, args(kept)), "{kept:?}");
        }
    }
}
