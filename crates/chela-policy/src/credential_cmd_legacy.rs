//! FROZEN: the production part of `credential_cmd.rs` at origin/main (179c2f58 = f5137bc1 for
//! that file), byte for byte below this header. It is the floor of the credential-command
//! policy (chela#435): whatever it refuses, the policy refuses, except the one `.gitignore`
//! shape. Never edit it; pinned by `credential_cmd::tests::legacy_golden_matches_main`.
//!
//! chela#403 (L1 of 3): refuse a command tool call that would run a command whose job is to
//! print a credential (`gh auth token`, `git credential fill`, a credential file read, an
//! env dump). The command is read the way bash reads it (quotes, `$(..)`, backticks, `sh -c`,
//! `eval`, heredocs, wrappers), so a printer buried in a wrapper is still found.
//!
//! This is a speed bump for a model that does it by accident, not a boundary: interpreter
//! payloads, variable indirection and script files are out of scope (L2/L3 cover them).
//! A refusal is the soft `credential-command.<class>`; the model gets no command text back.

use serde_json::Value;

use crate::{
    agent_launcher, env_split_string, is_command_tool, shell_assignment, shell_basename,
    shell_word, PolicyContext, PolicyDecision, PolicyEngine,
};

const MAX_DEPTH: u8 = 4;
/// Same cap as the policy event summary: a longer command is refused unread.
const MAX_SCAN_BYTES: usize = 64 * 1024;
/// Stands in for a substitution inside a word, so `g$(x)h` can never read as `gh`.
const SUB_MARK: char = '\u{1}';

const GH_TOKEN: &str = "gh-token";
const GIT_CREDENTIAL: &str = "git-credential";
const CREDENTIAL_FILE: &str = "credential-file";
const ENV_DUMP: &str = "env-dump";
const UNPARSABLE: &str = "unparsable";

/// Words that start a new command position (`{ gh auth token; }`, `if gh auth token; then`).
const RESERVED: &[&str] = &[
    "{", "}", "!", "if", "then", "do", "else", "elif", "while", "until", "done", "fi", "esac",
];

struct LexError;

#[derive(Default)]
struct Cmd {
    words: Vec<String>,
    redirs: Vec<String>,
    /// Heredoc bodies and here-strings: what a shell command would read as its script.
    stdin: Vec<String>,
    piped: bool,
    /// Index, in the same lex call, of the earlier pipeline stage feeding this one.
    pipe_from: Option<usize>,
    pipe_in: Pipe,
    /// A `find` whose output an `xargs` of a reading command consumes.
    feeds_reader: bool,
    touched: bool,
}

/// What a command's stdin is when an earlier pipeline stage feeds it.
#[derive(Default, Clone)]
enum Pipe {
    #[default]
    No,
    /// `echo`/`printf`/`cat <<EOF` of literal text: known, so it can be lexed.
    Literal(String),
    Unknown,
}

struct Heredoc {
    cmd: usize,
    delim: String,
    strip: bool,
    quoted: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Redir {
    None,
    /// `>` and friends: the target is written, not read.
    Out,
    /// `<`: the target is read.
    In,
    Heredoc {
        strip: bool,
    },
    HereString,
}

struct Lexer<'a> {
    c: &'a [char],
    i: usize,
    depth: u8,
    cmds: Vec<Cmd>,
    nested: Vec<Cmd>,
    cur: Cmd,
    word: String,
    in_word: bool,
    quoted: bool,
    redir: Redir,
    pending: Vec<Heredoc>,
}

/// Every simple command bash would run for `c`, substitution commands included.
fn lex(c: &[char], depth: u8) -> Result<Vec<Cmd>, LexError> {
    if depth > MAX_DEPTH {
        return Err(LexError);
    }
    let mut l = Lexer::new(c, depth);
    l.run()?;
    l.end_cmd(false);
    // A heredoc whose body never started (no newline after its line) is not read completely.
    if !l.pending.is_empty() {
        return Err(LexError);
    }
    let mut all = std::mem::take(&mut l.cmds);
    let inputs: Vec<Pipe> = all
        .iter()
        .map(|c| match (c.pipe_from, c.piped) {
            (Some(j), _) => literal_output(&all[j]),
            (None, true) => Pipe::Unknown,
            (None, false) => Pipe::No,
        })
        .collect();
    let feeders: Vec<usize> = all
        .iter()
        .filter(|c| {
            c.words
                .first()
                .is_some_and(|w| shell_basename(w) == "xargs")
        })
        .filter(|c| !c.words.iter().any(|w| NON_READING.contains(&w.as_str())))
        .filter_map(|c| c.pipe_from)
        .collect();
    for j in feeders {
        all[j].feeds_reader = true;
    }
    for (cmd, input) in all.iter_mut().zip(inputs) {
        cmd.pipe_in = input;
    }
    all.append(&mut l.nested);
    Ok(all)
}

impl<'a> Lexer<'a> {
    fn new(c: &'a [char], depth: u8) -> Self {
        Self {
            c,
            i: 0,
            depth,
            cmds: Vec::new(),
            nested: Vec::new(),
            cur: Cmd::default(),
            word: String::new(),
            in_word: false,
            quoted: false,
            redir: Redir::None,
            pending: Vec::new(),
        }
    }

    fn at(&self, k: usize) -> Option<char> {
        self.c.get(self.i + k).copied()
    }

    fn push(&mut self, ch: char) {
        self.word.push(ch);
        self.in_word = true;
    }

    fn finish_word(&mut self) {
        if !self.in_word {
            return;
        }
        let w = std::mem::take(&mut self.word);
        let quoted = std::mem::take(&mut self.quoted);
        self.in_word = false;
        self.cur.touched = true;
        match std::mem::replace(&mut self.redir, Redir::None) {
            Redir::None => self.cur.words.push(w),
            Redir::Out => {}
            Redir::In => self.cur.redirs.push(w),
            Redir::HereString => self.cur.stdin.push(w),
            Redir::Heredoc { strip } => self.pending.push(Heredoc {
                cmd: self.cmds.len(),
                delim: w,
                strip,
                quoted,
            }),
        }
    }

    fn end_cmd(&mut self, pipe: bool) {
        self.finish_word();
        self.redir = Redir::None;
        if self.cur.touched {
            let next = Cmd {
                piped: pipe,
                pipe_from: pipe.then_some(self.cmds.len()),
                ..Cmd::default()
            };
            self.cmds.push(std::mem::replace(&mut self.cur, next));
        } else if pipe {
            self.cur.piped = true;
        }
    }

    fn run(&mut self) -> Result<(), LexError> {
        while let Some(ch) = self.at(0) {
            match ch {
                ' ' | '\t' | '\r' => {
                    self.finish_word();
                    self.i += 1;
                }
                '\n' => {
                    self.i += 1;
                    self.end_cmd(false);
                    self.read_heredocs()?;
                }
                '\\' => match self.at(1) {
                    Some('\n') => self.i += 2,
                    Some(n) => {
                        self.quoted = true;
                        self.push(n);
                        self.i += 2;
                    }
                    None => self.i += 1,
                },
                '\'' => {
                    let end = (self.i + 1..self.c.len())
                        .find(|&k| self.c[k] == '\'')
                        .ok_or(LexError)?;
                    let lit: String = self.c[self.i + 1..end].iter().collect();
                    self.quoted = true;
                    self.in_word = true;
                    self.word.push_str(&lit);
                    self.i = end + 1;
                }
                '"' => {
                    self.i += 1;
                    self.quoted = true;
                    self.in_word = true;
                    self.dquote(true)?;
                }
                '`' | '$' if self.at(1) == Some('(') || ch == '`' => self.substitution()?,
                '$' if self.at(1) == Some('\'') => {
                    // ANSI-C quoting: a backslash escapes the next character, `\'` included.
                    let mut k = self.i + 2;
                    let mut lit = String::new();
                    loop {
                        match self.c.get(k) {
                            None => return Err(LexError),
                            Some('\\') => match self.c.get(k + 1) {
                                Some(&n @ ('\'' | '\\' | '"')) => {
                                    lit.push(n);
                                    k += 2;
                                }
                                Some(&n) => {
                                    lit.push('\\');
                                    lit.push(n);
                                    k += 2;
                                }
                                None => return Err(LexError),
                            },
                            Some('\'') => break,
                            Some(&n) => {
                                lit.push(n);
                                k += 1;
                            }
                        }
                    }
                    self.quoted = true;
                    self.in_word = true;
                    self.word.push_str(&lit);
                    self.i = k + 1;
                }
                '$' if self.at(1) == Some('"') => self.i += 1,
                '<' | '>' if self.at(1) == Some('(') => self.substitution()?,
                '<' | '>' => self.redirect(),
                '&' if self.at(1) == Some('>') => self.redirect(),
                '&' | ';' | '(' | ')' => {
                    self.i += 1;
                    self.end_cmd(false);
                }
                '|' => {
                    let or = self.at(1) == Some('|');
                    self.i += if or || self.at(1) == Some('&') { 2 } else { 1 };
                    self.end_cmd(!or);
                }
                '#' if !self.in_word => {
                    while self.at(0).is_some_and(|x| x != '\n') {
                        self.i += 1;
                    }
                }
                _ => {
                    self.push(ch);
                    self.i += 1;
                }
            }
        }
        Ok(())
    }

    /// At `<` `>` `&>`: drop an fd number, read the operator, arm the next word.
    fn redirect(&mut self) {
        if self.in_word && self.word.chars().all(|d| d.is_ascii_digit()) {
            self.word.clear();
            self.in_word = false;
            self.quoted = false;
        }
        self.finish_word();
        let mut op = String::new();
        while let Some(ch @ ('<' | '>' | '&' | '|' | '-')) = self.at(0) {
            // `-` only counts directly after `<<` (`<<-`); `&` and `|` only belong to `>&`, `>|`, `&>`.
            if ch == '-' && op != "<<" {
                break;
            }
            op.push(ch);
            self.i += 1;
        }
        self.cur.touched = true;
        self.redir = if op.starts_with("<<<") {
            Redir::HereString
        } else if op.starts_with("<<") {
            Redir::Heredoc {
                strip: op.ends_with('-'),
            }
        } else if op.starts_with('<') {
            Redir::In
        } else {
            Redir::Out
        };
    }

    /// Reads the bodies of the heredocs armed on the line that just ended.
    fn read_heredocs(&mut self) -> Result<(), LexError> {
        for h in std::mem::take(&mut self.pending) {
            let mut body = String::new();
            let mut closed = false;
            while self.i < self.c.len() {
                let end = (self.i..self.c.len())
                    .find(|&k| self.c[k] == '\n')
                    .unwrap_or(self.c.len());
                let line: String = self.c[self.i..end].iter().collect();
                self.i = (end + 1).min(self.c.len());
                let probe = line.trim_end_matches('\r');
                let probe = if h.strip {
                    probe.trim_start_matches('\t')
                } else {
                    probe
                };
                if probe == h.delim {
                    closed = true;
                    break;
                }
                body.push_str(&line);
                body.push('\n');
            }
            if !closed {
                return Err(LexError);
            }
            if !h.quoted {
                // An unquoted body expands `$(..)` and backticks like a double-quoted string.
                let chars: Vec<char> = body.chars().collect();
                let mut sub = Lexer::new(&chars, self.depth + 1);
                if sub.depth > MAX_DEPTH {
                    return Err(LexError);
                }
                sub.dquote(false)?;
                sub.end_cmd(false);
                self.nested.append(&mut sub.nested);
                self.nested.append(&mut sub.cmds);
            }
            if let Some(cmd) = self.cmds.get_mut(h.cmd) {
                cmd.stdin.push(body);
            }
        }
        Ok(())
    }

    /// Inside `"..."` (or an unquoted heredoc body when `!closed`): only `$(`, backticks and
    /// backslash are special. Substitutions are lexed; their output becomes a mark.
    fn dquote(&mut self, closed: bool) -> Result<(), LexError> {
        while let Some(ch) = self.at(0) {
            match ch {
                '"' if closed => {
                    self.i += 1;
                    return Ok(());
                }
                '\\' => match self.at(1) {
                    Some(n @ ('"' | '\\' | '$' | '`')) => {
                        self.word.push(n);
                        self.i += 2;
                    }
                    Some('\n') => self.i += 2,
                    _ => {
                        self.word.push('\\');
                        self.i += 1;
                    }
                },
                '`' => self.substitution()?,
                '$' if self.at(1) == Some('(') => self.substitution()?,
                _ => {
                    self.word.push(ch);
                    self.i += 1;
                }
            }
        }
        if closed {
            Err(LexError)
        } else {
            Ok(())
        }
    }

    /// At `$(`, `<(`, `>(` or a backtick: lex the inside as its own script.
    fn substitution(&mut self) -> Result<(), LexError> {
        let inner: Vec<char> = if self.c[self.i] == '`' {
            let mut k = self.i + 1;
            let mut out = Vec::new();
            loop {
                match self.c.get(k).copied() {
                    None => return Err(LexError),
                    Some('`') => break,
                    Some('\\') if matches!(self.c.get(k + 1), Some('`' | '\\' | '$')) => {
                        out.push(self.c[k + 1]);
                        k += 2;
                    }
                    Some(x) => {
                        out.push(x);
                        k += 1;
                    }
                }
            }
            self.i = k + 1;
            out
        } else {
            let dollar = self.c[self.i] == '$';
            let close = matching_paren(self.c, self.i + 2, 0).ok_or(LexError)?;
            let out = self.c[self.i + 2..close].to_vec();
            self.i = close + 1;
            // `$(( 1 << 2 ))`: arithmetic with no substitution inside is not a script.
            let nested_sub = out.contains(&'`') || out.windows(2).any(|w| w == ['$', '(']);
            if dollar && out.first() == Some(&'(') && out.last() == Some(&')') && !nested_sub {
                self.push(SUB_MARK);
                return Ok(());
            }
            out
        };
        let mut found = lex(&inner, self.depth + 1)?;
        self.nested.append(&mut found);
        self.push(SUB_MARK);
        Ok(())
    }
}

/// Index of the `)` that closes the `(` just before `from`; quotes and nested parens count.
/// Nested `"$(` recursion is capped at `MAX_DEPTH`: past it there is no answer (unparsable).
fn matching_paren(c: &[char], from: usize, nest: u8) -> Option<usize> {
    if nest > MAX_DEPTH {
        return None;
    }
    let mut depth = 1usize;
    let mut k = from;
    while k < c.len() {
        match c[k] {
            '\\' => k += 1,
            '\'' => k = (k + 1..c.len()).find(|&j| c[j] == '\'')?,
            '"' => {
                k += 1;
                while c.get(k).copied()? != '"' {
                    match c[k] {
                        '\\' => k += 1,
                        '$' if c.get(k + 1) == Some(&'(') => {
                            k = matching_paren(c, k + 2, nest + 1)?
                        }
                        _ => {}
                    }
                    k += 1;
                }
            }
            '`' => k = (k + 1..c.len()).find(|&j| c[j] == '`' && c[j - 1] != '\\')?,
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(k);
                }
            }
            _ => {}
        }
        k += 1;
    }
    None
}

/// The stdin a pipeline stage hands on, when it is literal text.
fn literal_output(c: &Cmd) -> Pipe {
    let skip = c
        .words
        .iter()
        .take_while(|f| shell_assignment(f).is_some() || RESERVED.contains(&f.as_str()))
        .count();
    let w = &c.words[skip..];
    let Some(first) = w.first().map(|f| shell_basename(f)) else {
        return Pipe::Unknown;
    };
    let args = &w[1..];
    match first {
        "echo" | "printf" if !args.iter().any(|a| a.contains(SUB_MARK)) => {
            let text = args
                .iter()
                .skip_while(|a| first == "echo" && a.starts_with('-'))
                .cloned()
                .collect::<Vec<_>>()
                .join(" ");
            Pipe::Literal(text.replace("\\n", "\n"))
        }
        "cat" if args.is_empty() && !c.stdin.is_empty() => Pipe::Literal(c.stdin.join("\n")),
        _ => Pipe::Unknown,
    }
}

/// How many leading words are options, for `command`/`builtin`.
fn leading_opts(args: &[String]) -> usize {
    args.iter()
        .take_while(|a| a.starts_with('-') && a.len() > 1)
        .count()
}

enum Unwrapped {
    Cmd(Vec<String>),
    EnvDump,
    Nothing,
}

/// Strips assignments, reserved words, `function`/`coproc`, `command`/`builtin` and `env`;
/// what is left starts with the real command. Other launchers are handled in `classify`.
fn unwrap(mut w: Vec<String>) -> Result<Unwrapped, LexError> {
    loop {
        while w
            .first()
            .is_some_and(|f| shell_assignment(f).is_some() || RESERVED.contains(&f.as_str()))
        {
            w.remove(0);
        }
        let Some(first) = w.first() else {
            return Ok(Unwrapped::Nothing);
        };
        match shell_basename(first) {
            "function" => drop(w.drain(..w.len().min(2))),
            "coproc" => {
                w.remove(0);
                if w.get(1).is_some_and(|x| x == "{") {
                    w.remove(0);
                }
            }
            "command" | "builtin" => {
                let n = leading_opts(&w[1..]);
                if w[1..=n]
                    .iter()
                    .any(|a| !a.starts_with("--") && a.contains(['v', 'V']))
                {
                    return Ok(Unwrapped::Nothing);
                }
                w.drain(..=n);
            }
            "env" => match unwrap_env(&w[1..])? {
                Some(next) => w = next,
                None => return Ok(Unwrapped::EnvDump),
            },
            _ => return Ok(Unwrapped::Cmd(w)),
        }
    }
}

/// `env [opts] [NAME=v].. [cmd ..]`; `None` when no command is left (env prints its environment).
fn unwrap_env(args: &[String]) -> Result<Option<Vec<String>>, LexError> {
    let mut i = 0;
    let mut split: Vec<String> = Vec::new();
    let split_string = |text: &str| -> Result<Vec<String>, LexError> {
        let words = env_split_string(text).ok_or(LexError)?;
        Ok(words.into_iter().map(|w| w.text).collect())
    };
    while let Some(a) = args.get(i) {
        i += 1;
        if a == "--" {
            break;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, val) = long
                .split_once('=')
                .map_or((long, None), |(n, v)| (n, Some(v)));
            let takes = matches!(name, "unset" | "chdir" | "split-string");
            let value = match val {
                Some(v) => Some(v.to_string()),
                None if takes => {
                    i += 1;
                    args.get(i - 1).cloned()
                }
                None => None,
            };
            if name == "split-string" {
                split = split_string(value.as_deref().unwrap_or(""))?;
            }
        } else if a.starts_with('-') && a.len() > 1 {
            let chars: Vec<char> = a.chars().skip(1).collect();
            for (k, ch) in chars.iter().enumerate() {
                if matches!(ch, 'u' | 'C' | 'S' | 'P') {
                    let tail: String = chars[k + 1..].iter().collect();
                    let value = if tail.is_empty() {
                        i += 1;
                        args.get(i - 1).cloned().unwrap_or_default()
                    } else {
                        tail
                    };
                    if *ch == 'S' {
                        split = split_string(&value)?;
                    }
                    break;
                }
            }
        } else {
            i -= 1;
            break;
        }
    }
    while args.get(i).is_some_and(|a| shell_assignment(a).is_some()) {
        i += 1;
    }
    split.extend(args.get(i..).unwrap_or(&[]).iter().cloned());
    Ok(if split.is_empty() { None } else { Some(split) })
}

/// The class for a `gh` call: the token printers and the git credential helper.
fn gh_class(args: &[String]) -> Option<&'static str> {
    // Leading global flags (`-R o/r`, `--hostname h`) take a value unless written `--x=v`.
    let mut i = 0;
    while args.get(i).is_some_and(|a| a.starts_with('-')) {
        i += if args[i].contains('=') { 1 } else { 2 };
    }
    let pos: Vec<&str> = args
        .get(i..)
        .unwrap_or(&[])
        .iter()
        .map(String::as_str)
        .filter(|a| !a.starts_with('-'))
        .collect();
    match pos.as_slice() {
        ["auth", "token", ..] => Some(GH_TOKEN),
        ["auth", "git-credential", ..] => Some(GIT_CREDENTIAL),
        ["auth", "status", ..]
            if args.iter().any(|a| {
                a == "--show-token"
                    || (a.starts_with('-') && !a.starts_with("--") && a.contains('t'))
            }) =>
        {
            Some(GH_TOKEN)
        }
        _ => None,
    }
}

fn git_credential(args: &[String]) -> bool {
    let mut i = 0;
    while let Some(a) = args.get(i) {
        match a.as_str() {
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" => i += 2,
            _ if a.starts_with('-') => i += 1,
            _ => break,
        }
    }
    let Some(sub) = args.get(i) else { return false };
    let tail = &args[i + 1..];
    (sub == "credential" && tail.first().is_some_and(|t| t == "fill"))
        || (sub.starts_with("credential-") && tail.iter().any(|t| t == "get"))
}

/// Commands that print the whole environment (or all variables). `ps` counts through its BSD
/// `e` flag and `-E`, which append each process's environment.
fn env_dump(base: &str, args: &[String]) -> bool {
    match base {
        "printenv" => args.iter().all(|a| a.starts_with('-')),
        "set" => args.is_empty(),
        "export" | "declare" | "typeset" | "readonly" => args.iter().all(|a| {
            a.len() > 1
                && a.starts_with('-')
                && a[1..].chars().all(|c| matches!(c, 'p' | 'x' | 'g'))
        }),
        "ps" => {
            let mut after_flag = false;
            args.iter().any(|a| {
                let dash = a.starts_with('-');
                let hit = if dash {
                    !a.starts_with("--") && a.contains('E')
                } else {
                    !after_flag
                        && a.len() <= 8
                        && a.contains(['e', 'E'])
                        && a.chars().all(|c| c.is_ascii_alphabetic())
                };
                after_flag = dash;
                hit
            })
        }
        _ => false,
    }
}

/// Verbs that name a credential path without reading it.
const NON_READING: &[&str] = &[
    "rm", "rmdir", "mkdir", "touch", "ls", "stat", "chmod", "chown", "chgrp", "test", "[", "wc",
];

/// A word that names a credential file. `.git-credentials` and `.secrets/` count wherever
/// they are; `gh/hosts.yml` and `/proc/*/environ` only when anchored (`~`, `$HOME`, absolute),
/// so a relative `docs/gh/hosts.yml` fixture is not one.
fn is_credential_path(word: &str) -> bool {
    if word.contains(char::is_whitespace) {
        return false;
    }
    let value = word.split_once('=').map_or(word, |(_, v)| v);
    [word, value].into_iter().any(|w| {
        // A leading `~`, `/`, `$..`, `${..}` or substitution hides an unknown prefix.
        let anchored = w.starts_with(['~', '/', '$', SUB_MARK]);
        let parts: Vec<&str> = w
            .split('/')
            .filter(|p| !p.is_empty() && *p != ".")
            .collect();
        let Some(last) = parts.last() else {
            return false;
        };
        let n = parts.len();
        *last == ".git-credentials"
            || parts[..n - 1].contains(&".secrets")
            || (*last == "hosts.yml" && n >= 3 && parts[n - 2] == "gh" && parts[n - 3] == ".config")
            || (anchored
                && ((*last == "hosts.yml" && n >= 2 && parts[n - 2] == "gh")
                    || (*last == "environ" && parts.contains(&"proc"))))
    })
}

fn is_shell(base: &str) -> bool {
    shell_word(base) || matches!(base, "fish" | "ash" | "csh" | "tcsh")
}

/// A shell's script: `-c STRING`, a script file (unknown), or stdin (`None`, then read from `stdin`).
fn shell_script(args: &[String]) -> Option<Option<&str>> {
    let mut c_flag = false;
    let mut stdin_flag = false;
    let mut i = 0;
    while let Some(a) = args.get(i) {
        i += 1;
        match a.as_str() {
            "--" => break,
            "-o" | "+o" | "-O" | "+O" | "--rcfile" | "--init-file" => i += 1,
            _ if a.starts_with('-') && !a.starts_with("--") => {
                c_flag |= a.contains('c');
                stdin_flag |= a.contains('s');
            }
            _ if a.starts_with("--") || a.starts_with('+') => {}
            _ => {
                i -= 1;
                break;
            }
        }
    }
    if c_flag {
        return args.get(i).map(|s| Some(s.as_str()));
    }
    if stdin_flag || args.get(i).is_none() {
        return Some(None);
    }
    None
}

fn scan(script: &str, depth: u8) -> Result<Option<&'static str>, LexError> {
    let chars: Vec<char> = script.chars().collect();
    let mut failed = false;
    for cmd in lex(&chars, depth)? {
        match classify(&cmd, depth, None) {
            Ok(Some(class)) => return Ok(Some(class)),
            Ok(None) => {}
            Err(LexError) => failed = true,
        }
    }
    if failed {
        Err(LexError)
    } else {
        Ok(None)
    }
}

/// A command made of `words` that reads the same stdin as `outer` (a wrapper's operand, a
/// `find -exec` command).
fn classify_words(
    words: &[String],
    outer: &Cmd,
    depth: u8,
    in_launcher: Option<bool>,
) -> Result<Option<&'static str>, LexError> {
    if depth > MAX_DEPTH {
        return Err(LexError);
    }
    let cmd = Cmd {
        words: words.to_vec(),
        stdin: outer.stdin.clone(),
        pipe_in: outer.pipe_in.clone(),
        feeds_reader: outer.feeds_reader,
        ..Cmd::default()
    };
    classify(&cmd, depth, in_launcher)
}

/// A launcher (`sudo`, `timeout`, `xargs`, `ssh`, ...) runs the command among its operands.
/// Their option grammars differ, so rather than parse each one every operand that can start
/// the command is classified: the words after options, option values, numbers and
/// assignments, and after another launcher. The first plain word ends the walk.
fn classify_launcher(
    base: &str,
    args: &[String],
    outer: &Cmd,
    depth: u8,
) -> Result<Option<&'static str>, LexError> {
    let mut start = 0;
    if base == "ssh" {
        // `-p 22 host cmd`: skip to the host, the command is everything after it.
        let valued = "pilFJLRDbceEImOSwWBQ";
        let mut k = 0;
        while let Some(a) = args.get(k) {
            let takes = a.len() == 2 && a.starts_with('-') && valued.contains(&a[1..]);
            k += if takes {
                2
            } else if a.starts_with('-') {
                1
            } else {
                break;
            };
        }
        start = (k + 1).min(args.len());
        if let Some(class) = scan(&args[start..].join(" "), depth + 1)? {
            return Ok(Some(class));
        }
    }
    let mut path_at = None;
    let mut housekeeping = false;
    let mut after_flag = false;
    let mut spare = matches!(base, "flock" | "taskset" | "chrt");
    for (k, a) in args.iter().enumerate().skip(start) {
        if a.starts_with('-') {
            after_flag = true;
            continue;
        }
        let value_like =
            a.starts_with(|c: char| c.is_ascii_digit()) || shell_assignment(a).is_some();
        if let Some(class) = classify_words(&args[k..], outer, depth, Some(false))? {
            return Ok(Some(class));
        }
        // `watch 'cmd args'`: the command is one string.
        if base == "watch" && path_at.is_none() && !value_like && a.contains(char::is_whitespace) {
            if let Some(class) = scan(a, depth + 1)? {
                return Ok(Some(class));
            }
        }
        if !value_like {
            // The first word that can be a command is the one whose path arguments are read.
            path_at.get_or_insert(k);
        }
        housekeeping |= NON_READING.contains(&shell_basename(a));
        let go_on = after_flag
            || value_like
            || agent_launcher(shell_basename(a))
            || std::mem::take(&mut spare);
        if !go_on {
            break;
        }
        after_flag = false;
    }
    // Option values look like commands (`-u root ls ~/x`): a housekeeping verb anywhere on the
    // walk means the operand is not read; otherwise the first command-like word is.
    if let (false, Some(k)) = (housekeeping, path_at) {
        if let Some(class) = classify_words(&args[k..], outer, depth, Some(true))? {
            return Ok(Some(class));
        }
    }
    if matches!(base, "su" | "script") {
        // `su -c STRING`, `script -qc STRING`, `su --command=STRING`.
        for (k, a) in args.iter().enumerate() {
            let text = match a.strip_prefix("--command=") {
                Some(v) => Some(v),
                None if a.starts_with('-') && !a.starts_with("--") && a.contains('c') => {
                    args.get(k + 1).map(String::as_str)
                }
                None => None,
            };
            if let Some(class) = text.map_or(Ok(None), |t| scan(t, depth + 1))? {
                return Ok(Some(class));
            }
        }
    }
    Ok(None)
}

/// The words of `args` that a credential-path check applies to: a pattern is not a path
/// (`grep -rn .git-credentials docs`, `find . -name .git-credentials`).
fn path_words<'a>(base: &str, args: &'a [String], find_reads: bool) -> Vec<&'a String> {
    let mut skip_next_value = false;
    let mut pattern_taken = args.iter().any(|a| a == "-e");
    let mut out = Vec::new();
    for a in args {
        if std::mem::take(&mut skip_next_value) {
            continue;
        }
        match base {
            // What follows `-exec` is a command of its own, classified separately.
            "find" if matches!(a.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") => break,
            "find"
                if !find_reads
                    && matches!(
                        a.as_str(),
                        "-name" | "-iname" | "-path" | "-ipath" | "-regex" | "-wholename"
                    ) =>
            {
                skip_next_value = true;
                continue;
            }
            "grep" | "egrep" | "fgrep" | "rg" | "ag" | "ack"
                if !a.starts_with('-') && !pattern_taken =>
            {
                pattern_taken = true;
                continue;
            }
            _ => {}
        }
        out.push(a);
    }
    out
}

/// The git subcommand: the first word that is not a global option or an option's value.
fn git_subcommand(args: &[String]) -> Option<&str> {
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--exec-path" => {
                it.next();
            }
            _ if a.starts_with('-') => {}
            _ => return Some(a),
        }
    }
    None
}

fn classify(
    cmd: &Cmd,
    depth: u8,
    in_launcher: Option<bool>,
) -> Result<Option<&'static str>, LexError> {
    let words = match unwrap(cmd.words.clone())? {
        Unwrapped::EnvDump => return Ok(Some(ENV_DUMP)),
        Unwrapped::Nothing => Vec::new(),
        Unwrapped::Cmd(w) => w,
    };
    let base = words.first().map_or("", |w| shell_basename(w));
    let args = words.get(1..).unwrap_or(&[]);
    if base == "gh" {
        if let Some(class) = gh_class(args) {
            return Ok(Some(class));
        }
    }
    if (base == "git" && git_credential(args))
        || (base.starts_with("git-credential-") && args.iter().any(|a| a == "get"))
    {
        return Ok(Some(GIT_CREDENTIAL));
    }
    if env_dump(base, args) {
        return Ok(Some(ENV_DUMP));
    }
    if base == "eval" {
        if let Some(class) = scan(&args.join(" "), depth + 1)? {
            return Ok(Some(class));
        }
    }
    if is_shell(base) {
        match shell_script(args) {
            Some(Some(s)) => {
                if let Some(class) = scan(s, depth + 1)? {
                    return Ok(Some(class));
                }
            }
            Some(None) => {
                for s in &cmd.stdin {
                    if let Some(class) = scan(s, depth + 1)? {
                        return Ok(Some(class));
                    }
                }
                match &cmd.pipe_in {
                    Pipe::Literal(text) => {
                        if let Some(class) = scan(text, depth + 1)? {
                            return Ok(Some(class));
                        }
                    }
                    // A script nobody can read ahead of time: refused.
                    Pipe::Unknown => return Err(LexError),
                    Pipe::No => {}
                }
            }
            None => {}
        }
    }
    // The path check belongs to the command a launcher runs, which the walk above classified.
    let launcher = !is_shell(base)
        && base != "find"
        && (agent_launcher(base) || matches!(base, "watch" | "ssh" | "su" | "busybox"));
    if base == "find" {
        let mut i = 0;
        while i < args.len() {
            if matches!(args[i].as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
                let end = args[i + 1..]
                    .iter()
                    .position(|w| w == ";" || w == "+")
                    .map_or(args.len(), |p| i + 1 + p);
                if let Some(class) = classify_words(&args[i + 1..end], cmd, depth + 1, None)? {
                    return Ok(Some(class));
                }
                i = end;
            }
            i += 1;
        }
    } else if in_launcher.is_none() && launcher {
        if let Some(class) = classify_launcher(base, args, cmd, depth)? {
            return Ok(Some(class));
        }
    }
    let git_housekeeping = base == "git"
        && git_subcommand(args).is_some_and(|a| matches!(a, "add" | "rm" | "check-ignore"));
    // A `find` that hands its matches to a reader names credential files by its patterns.
    let find_reads = base == "find"
        && (cmd.feeds_reader
            || args.windows(2).any(|w| {
                matches!(w[0].as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")
                    && !NON_READING.contains(&shell_basename(&w[1]))
            }));
    // Inside a launcher walk only the first operand sees the path words: later ones are its own arguments.
    let reads = !NON_READING.contains(&base)
        && !git_housekeeping
        && !launcher
        && in_launcher != Some(false);
    let hit = (reads
        && words
            .iter()
            .take(1)
            .chain(path_words(base, args, find_reads))
            .any(|w| is_credential_path(w)))
        || cmd.redirs.iter().any(|w| is_credential_path(w));
    Ok(hit.then_some(CREDENTIAL_FILE))
}

fn reason(class: &str) -> &'static str {
    match class {
        GH_TOKEN => "this command prints a GitHub token. Use `gh` subcommands directly (they authenticate themselves); never capture or echo a token",
        GIT_CREDENTIAL => "this command asks a git credential helper for a secret. Let git authenticate itself; never capture or echo a credential",
        CREDENTIAL_FILE => "this command reads a credential file. A human reads it, not the model",
        ENV_DUMP => "this command dumps the whole environment. `compgen -e` lists names; `printenv NAME` reads one non-secret value",
        _ => "this command could not be fully read (unterminated quote or substitution, nested too deep, too long, or a script piped in that cannot be seen). Rewrite it as plain commands",
    }
}

/// chela#403: always-on refusal of credential printers. See the module doc.
#[derive(Debug, Clone, Copy, Default)]
pub struct CredentialCommandPolicy;

impl PolicyEngine for CredentialCommandPolicy {
    fn check(
        &self,
        tool_name: &str,
        input: &Value,
        _ctx: Option<&PolicyContext>,
    ) -> PolicyDecision {
        if !is_command_tool(tool_name) {
            return PolicyDecision::Allow;
        }
        // An empty or non-string command is GitSafetyPolicy's refusal; do not double-deny.
        let Some(command) = input
            .get("command")
            .and_then(Value::as_str)
            .filter(|c| !c.is_empty())
        else {
            return PolicyDecision::Allow;
        };
        // Anything that cannot be read completely is refused, whatever it holds.
        let class = if command.len() > MAX_SCAN_BYTES {
            Some(UNPARSABLE)
        } else {
            scan(command, 0).unwrap_or(Some(UNPARSABLE))
        };
        match class {
            None => PolicyDecision::Allow,
            Some(class) => PolicyDecision::Deny {
                policy_id: self.sub_id(class),
                reason: format!(
                    "refused: {}. Human override: CHELA_POLICY_OVERRIDE={}",
                    reason(class),
                    self.sub_id(class)
                ),
            },
        }
    }

    fn policy_id(&self) -> &'static str {
        "credential-command"
    }
}
