//! FROZEN — never edit this file (chela#435, PR #591). It is main's credential-command reader
//! as it is at origin/main 8e9f04be (`crates/chela-policy/src/credential_cmd.rs` there), copied
//! verbatim with only its tests left out and its `legacy` module taken from the parent
//! (`use super::legacy;` in place of the `#[path]` declaration, and the test-only
//! `scale_budget` declaration dropped). It is the floor of `credential_cmd.rs`, like
//! `credential_cmd_legacy.rs`: whatever main refuses stays refused, read by main's own code.
//! A test pins its hash.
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

use super::legacy;

const MAX_DEPTH: u8 = 4;
/// The most launcher operands one command walks (`sudo nice timeout .. cmd`), and the most
/// `env`/`command`/`builtin`/`function`/`coproc` words one command strips (c1.2): past it the
/// command is refused unread, so the work per command stays linear.
const MAX_CHAIN: usize = 64;
/// Same cap as the policy event summary: a longer command is refused unread.
const MAX_SCAN_BYTES: usize = 64 * 1024;
/// Stands in for a substitution inside a word, so `g$(x)h` can never read as `gh`.
const SUB_MARK: char = '\u{1}';
/// The most nested [`STRING_LAUNCHERS`] readings one check makes: past it, refused unread.
const MAX_STRING_LAUNCHERS: usize = 16;
/// The most pipe-literal bytes the readers of one check lex: past it, refused unread.
const MAX_LITERAL_BYTES: usize = 4 * MAX_SCAN_BYTES;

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

thread_local! {
    /// chela#435 c1.4, for the one check running on this thread: whether a git command named a
    /// credential path (it may stage it) and whether one prints index or history content.
    static GIT_STEPS: std::cell::Cell<(bool, bool)> = const { std::cell::Cell::new((false, false)) };
    /// [`string_launcher`] readings open now, and how many nested ones this check made
    /// (chela#435, the work cap).
    static STRING_SEEN: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
    /// Bytes of pipe literals read by readers in this check (chela#435, [`literal_budget`]).
    static LITERAL_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Default)]
struct Cmd {
    words: Vec<String>,
    redirs: Vec<String>,
    /// Heredoc bodies and here-strings: what a shell command would read as its script.
    stdin: Vec<String>,
    /// The here-strings alone (`xargs cat <<< FILE` reads FILE).
    herestrings: Vec<String>,
    piped: bool,
    /// Index, in the same lex call, of the earlier pipeline stage feeding this one.
    pipe_from: Option<usize>,
    pipe_in: Pipe,
    /// The stream this command reads on stdin (0: the script's own stdin) and the one it writes.
    /// A pipe joins two streams; a compound command's body shares the compound's streams.
    inp: Option<usize>,
    out: usize,
    /// In the body of a compound command, which can read its stdin line by line
    /// (`while read f; do ..; done`, `{ read f; ..; }`).
    in_body: bool,
    /// What this command writes reaches a command that reads the files it names.
    reader_downstream: bool,
    touched: bool,
}

/// An open compound command: `{ }`, `( )`, `if .. fi` or a loop.
struct Scope {
    close: &'static str,
    inp: Option<usize>,
    out: usize,
}

/// What a command's stdin is when an earlier pipeline stage feeds it.
#[derive(Default, Clone)]
enum Pipe {
    #[default]
    No,
    /// `echo`/`printf`/`cat <<EOF` of literal text: known, so it can be lexed. Each reading
    /// is lexed on its own (a `printf` is read both as its format would print and word by word);
    /// the flag is false when the text may still be something else (an escape, a conversion).
    Literal(std::rc::Rc<[String]>, bool),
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
    scopes: Vec<Scope>,
    streams: usize,
    /// The output stream of a `( .. )` that just closed, for a `|` right after it.
    closed: Option<usize>,
}

/// Every simple command bash would run for `c`, substitution commands included.
fn lex(c: &[char], depth: u8) -> Result<Vec<Cmd>, LexError> {
    lex_stdin(c, depth).map(|(cmds, _)| cmds)
}

/// [`lex`], plus whether the script's own stdin reaches a command that reads the files it names.
fn lex_stdin(c: &[char], depth: u8) -> Result<(Vec<Cmd>, bool), LexError> {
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
    // Per stream, its writers that run a command: how many, and the last one.
    let mut writers = vec![(0usize, 0usize); l.streams + 1];
    for (k, w) in all.iter().enumerate() {
        if !command_start(&w.words).is_empty() {
            writers[w.out] = (writers[w.out].0 + 1, k);
        }
    }
    // A writer's literal is built once and shared by every body command reading it.
    let mut built: Vec<Option<Pipe>> = vec![None; all.len()];
    let mut inputs: Vec<Pipe> = Vec::with_capacity(all.len());
    for c in &all {
        inputs.push(match (c.pipe_from, c.piped, c.inp) {
            (Some(j), _, _) => literal_output(&all[j]),
            (None, true, _) => Pipe::Unknown,
            // chela#435: a compound body reads the pipe into the compound (`echo env | if ..;
            // then sh; fi`): its one writer's literal, else unknown.
            (None, false, Some(s)) if s != 0 && c.in_body => match writers[s] {
                (1, k) => built[k]
                    .get_or_insert_with(|| literal_output(&all[k]))
                    .clone(),
                _ => Pipe::Unknown,
            },
            _ => Pipe::No,
        });
    }
    // Taint, back to front: a stream reaches a reader when a command reading it is one, or
    // passes it on (every command may copy its stdin to its stdout) to a stream that does.
    let mut hits = vec![false; l.streams + 1];
    for c in all.iter().rev() {
        if let Some(s) = c.inp {
            if hits[c.out] || consumes(c, depth) {
                hits[s] = true;
            }
        }
    }
    for (cmd, input) in all.iter_mut().zip(inputs) {
        cmd.pipe_in = input;
        cmd.reader_downstream = hits[cmd.out];
    }
    all.append(&mut l.nested);
    Ok((all, hits[0]))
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
            scopes: Vec::new(),
            streams: 0,
            closed: None,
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
            Redir::HereString => {
                self.cur.herestrings.push(w.clone());
                self.cur.stdin.push(w);
            }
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
        let closed = self.closed.take();
        if self.cur.touched {
            self.place(pipe, closed);
            let next = Cmd {
                piped: pipe,
                pipe_from: pipe.then_some(self.cmds.len()),
                inp: pipe.then_some(self.cur.out),
                ..Cmd::default()
            };
            self.cmds.push(std::mem::replace(&mut self.cur, next));
        } else if pipe {
            self.cur.piped = true;
            self.cur.inp = closed;
        }
    }

    fn stream(&mut self) -> usize {
        self.streams += 1;
        self.streams
    }

    /// The stdin a command here reads: its pipe, else the enclosing compound's, else the script's.
    fn stdin_here(&self) -> Option<usize> {
        self.cur
            .inp
            .or_else(|| self.scopes.last().map_or(Some(0), |s| s.inp))
    }

    fn open(&mut self, close: &'static str, inp: Option<usize>) {
        let out = self.stream();
        self.scopes.push(Scope { close, inp, out });
    }

    /// Sets the streams of the command being ended. Its leading reserved words open and close
    /// compound commands (`{`, `if`, loops; `}`, `fi`, `done`), whose bodies share their streams.
    fn place(&mut self, pipe: bool, closed: Option<usize>) {
        let inp = self.stdin_here();
        let mut ended = closed.filter(|_| self.cur.words.is_empty());
        let mut header = false;
        for k in 0..self.cur.words.len() {
            let close = match self.cur.words[k].as_str() {
                "{" => "}",
                "if" => "fi",
                "while" | "until" | "for" | "select" => "done",
                w @ ("}" | "fi" | "done") => {
                    if self.scopes.last().is_some_and(|s| s.close == w) {
                        ended = self.scopes.pop().map(|s| s.out);
                    }
                    continue;
                }
                "then" | "do" | "else" | "elif" | "!" => continue,
                _ => break,
            };
            self.open(close, inp);
            // `for x in ..` is a header, not a body that reads stdin.
            if matches!(self.cur.words[k].as_str(), "for" | "select") {
                header = true;
                break;
            }
        }
        self.cur.inp = inp;
        self.cur.in_body = !header && !self.scopes.is_empty();
        self.cur.out = match (ended, self.scopes.last()) {
            (Some(out), _) => out,
            (None, Some(s)) if !pipe => s.out,
            _ => self.stream(),
        };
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
                '(' => {
                    self.i += 1;
                    let at_start = !self.cur.touched && !self.in_word;
                    self.end_cmd(false);
                    if at_start {
                        let inp = self.stdin_here();
                        self.open(")", inp);
                    }
                }
                ')' => {
                    self.i += 1;
                    self.end_cmd(false);
                    if self.scopes.last().is_some_and(|s| s.close == ")") {
                        self.closed = self.scopes.pop().map(|s| s.out);
                    }
                }
                '&' | ';' => {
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
        let writes = self.c[self.i] == '>';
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
        // chela#435: `tee >(sh)`: what reads stdin in `>(..)` reads data nobody can see.
        for cmd in found.iter_mut().filter(|c| writes && c.inp == Some(0)) {
            if matches!(cmd.pipe_in, Pipe::No) {
                cmd.pipe_in = Pipe::Unknown;
            }
        }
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
            let words: Vec<&String> = args
                .iter()
                .skip_while(|a| first == "echo" && a.starts_with('-'))
                .collect();
            let text = words
                .iter()
                .map(|w| w.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            let mut readings = vec![text.replace("\\n", "\n")];
            // chela#435: echo takes only `-n`, `-e`, `-E` clusters (`echo -v` prints `-v`), and
            // an escape other than `\n` (`\x65`, `\0145`) may spell anything: past the plain
            // reading the output is not known. `printf` is read as its format prints too.
            let opts = args
                .iter()
                .take_while(|a| {
                    a.len() > 1 && a.starts_with('-') && a[1..].chars().all(|c| "neE".contains(c))
                })
                .count();
            let known = if first == "echo" {
                readings.push(args[opts..].join(" "));
                let spelled = args.join(" ");
                let mut escapes = spelled.split('\\').skip(1);
                !escapes.any(|t| t.starts_with(|c| "abcefrtuvxU01234567".contains(c)))
            } else {
                let out = printf_output(args);
                let known = out.is_some();
                readings.extend(out);
                known
            };
            Pipe::Literal(readings.into(), known)
        }
        "cat" if args.is_empty() && !c.stdin.is_empty() => {
            Pipe::Literal(vec![c.stdin.join("\n")].into(), true)
        }
        _ => Pipe::Unknown,
    }
}

/// chela#435: what `printf FORMAT ARGS..` prints, the format reused while arguments are left;
/// `None` for an option, a conversion other than `%s`/`%b`/`%%`, or an escape other than
/// `\n`, `\t`, `\\` (they may spell any text).
fn printf_output(args: &[String]) -> Option<String> {
    let args = args.strip_prefix(&["--".to_string()]).unwrap_or(args);
    let (format, mut rest) = args.split_first()?;
    if format.starts_with('-') {
        return None;
    }
    let escape = |c: char| match c {
        'n' => Some('\n'),
        't' => Some('\t'),
        '\\' => Some('\\'),
        _ => None,
    };
    let mut out = String::new();
    loop {
        let mut used = false;
        let mut chars = format.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => out.push(escape(chars.next()?)?),
                '%' => match chars.next()? {
                    '%' => out.push('%'),
                    conv @ ('s' | 'b') => {
                        used = true;
                        let (arg, tail) = rest.split_first().map_or(("", rest), |(a, t)| (a, t));
                        if conv == 'b' && arg.contains('\\') {
                            return None;
                        }
                        out.push_str(arg);
                        rest = tail;
                    }
                    _ => return None,
                },
                _ => out.push(c),
            }
        }
        if !used || rest.is_empty() {
            return Some(out);
        }
        // chela#435: the format is reused per argument (length x count): past the scan cap the
        // output is unknown, so a shell reading it is refused.
        if out.len() > MAX_SCAN_BYTES {
            return None;
        }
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
    for _ in 0..=MAX_CHAIN {
        // One drain per round: `A=1 A=1 .. cmd` stays linear.
        let skip = w.len() - command_start(&w).len();
        // chela#435: a run of reserved words (`! ! .. cmd`) past the cap is refused unread, so
        // the frozen copy's quadratic walk of it never runs.
        if w[..skip]
            .iter()
            .filter(|f| RESERVED.contains(&f.as_str()))
            .count()
            > MAX_CHAIN
        {
            return Err(LexError);
        }
        w.drain(..skip);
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
    // c1.2: `env env .. cmd` past the cap is refused unread (each round copies the words).
    Err(LexError)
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
            if long_opt(a, &["argv0"]) {
                return Err(LexError);
            }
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
                // chela#435: `env -a NAME` (argv0) shifts the command: refused unread.
                if *ch == 'a' {
                    return Err(LexError);
                }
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
        // No names: a listing of (some) variables, unless it lists functions (`-f`, `-F`).
        "export" | "declare" | "typeset" | "readonly" => args
            .iter()
            .all(|a| a.len() > 1 && a.starts_with('-') && !a.contains(['f', 'F'])),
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

/// The verb table: commands that only name a path operand (move, link, test, print the name)
/// and never print the file's content. `git:add` rows are a git subcommand. Any other
/// command, an unknown one included, reads its path operands.
const NAMES: &str = "rm rmdir mkdir touch ls stat chmod chown chgrp test [ wc \
    git:add git:rm git:check-ignore";
/// Whether the command `words` is a verb from [`NAMES`].
fn names_verb(words: &[String]) -> bool {
    let Some(first) = words.first() else {
        return false;
    };
    // c1.6: `wc --files0-from=F`, `git add --pathspec-from-file=F` read F (a name per entry,
    // echoed back in each error), so they are readers, not name verbs. Abbreviated too.
    if words[1..]
        .iter()
        .any(|a| long_opt(a, &["files0-from", "pathspec-from-file"]))
    {
        return false;
    }
    let base = shell_basename(first);
    NAMES
        .split_ascii_whitespace()
        .any(|row| match row.split_once(':') {
            None => row == base,
            Some((verb, sub)) => verb == base && git_subcommand(&words[1..]) == Some(sub),
        })
}

/// Whether `a` is `--X` or `--X=v` with X a non-empty prefix of one of `names`. git and GNU
/// getopt take any unambiguous prefix (`--patc`, `--files0-fr`), even one letter when it is
/// unique; any prefix counts, an ambiguous one too (fail closed).
fn long_opt(a: &str, names: &[&str]) -> bool {
    let Some(x) = a.strip_prefix("--") else {
        return false;
    };
    let x = x.split_once('=').map_or(x, |(n, _)| n);
    !x.is_empty() && names.iter().any(|n| n.starts_with(x))
}

/// Leading assignments and reserved words: not the command.
fn command_start(words: &[String]) -> &[String] {
    let skip = words
        .iter()
        .take_while(|f| shell_assignment(f).is_some() || RESERVED.contains(&f.as_str()))
        .count();
    &words[skip..]
}

/// Runs the command in its operands (`chronic`, `parallel` and `watch` too, not `find`).
fn launches(base: &str) -> bool {
    (agent_launcher(base) || matches!(base, "chronic" | "watch"))
        && !is_shell(base)
        && base != "find"
}

/// Whether `words`, through its launchers, runs only a name verb. Every word the launcher walk
/// could take for the command but the last must be a launcher or a value (fail closed).
fn names_only(words: &[String]) -> bool {
    let w = command_start(words);
    let Some(first) = w.first() else {
        return true;
    };
    if names_verb(w) {
        return true;
    }
    if !launches(shell_basename(first)) {
        return false;
    }
    let (ops, unknown) = launcher_operands(shell_basename(first), &w[1..], 0);
    let Some((&last, rest)) = ops.split_last().filter(|_| !unknown) else {
        return !unknown;
    };
    rest.iter()
        .all(|&k| value_like(&w[1 + k]) || launches(shell_basename(&w[1 + k])))
        && names_verb(&w[1 + last..])
}

/// Whether a command turns what it reads on stdin into file reads: an `xargs` or `parallel` of
/// a reader, a shell or `eval` whose script does, a substitution (`cat $(cat)`), or, in a
/// compound body, a reader of a variable (`while read f; do cat "$f"; done`).
fn consumes(c: &Cmd, depth: u8) -> bool {
    let w = command_start(&c.words);
    let base = w.first().map_or("", |f| shell_basename(f));
    let mut starts = if w.is_empty() { vec![] } else { vec![0] };
    if launches(base) {
        starts.extend(
            launcher_operands(base, &w[1..], 0)
                .0
                .into_iter()
                .map(|k| k + 1),
        );
    }
    for s in starts {
        let run = &w[s..];
        let base = shell_basename(&run[0]);
        let script = match base {
            "xargs" | "parallel" => return !names_only(run),
            "eval" => Some(run[1..].join(" ")),
            _ if is_shell(base) => match shell_script(&run[1..]) {
                Some(Some(text)) => Some(text.to_string()),
                _ => None,
            },
            _ => None,
        };
        if let Some(text) = script {
            let chars: Vec<char> = text.chars().collect();
            return lex_stdin(&chars, depth + 1).map_or(true, |(_, hit)| hit);
        }
    }
    // A substitution runs a command of its own, which may read this stdin.
    let sub = c.words.iter().any(|x| x.contains(SUB_MARK));
    let derefs = c
        .words
        .iter()
        .chain(&c.redirs)
        .any(|x| x.contains(['$', SUB_MARK]));
    // `while read l; do echo "$l"; done` passes names on to its stdout, read or not downstream.
    let echoes = matches!(base, "echo" | "printf") && c.redirs.is_empty();
    (sub || (c.in_body && derefs && !echoes)) && (sub && c.in_body || !names_only(w))
}

/// The slice from the `xargs` a command runs (through launchers), when it runs one.
fn xargs_run(words: &[String]) -> Option<&[String]> {
    let w = command_start(words);
    let base = shell_basename(w.first()?);
    if base == "xargs" {
        return Some(w);
    }
    if !launches(base) {
        return None;
    }
    launcher_operands(base, &w[1..], 0)
        .0
        .into_iter()
        .map(|k| &w[1 + k..])
        .find(|run| shell_basename(&run[0]) == "xargs")
}

#[derive(Clone, Copy, PartialEq)]
enum PathClass {
    File,
    Dir,
}

#[derive(Clone, Copy, PartialEq)]
enum Anchor {
    /// Wherever the path is.
    Any,
    /// Starts with `~`, `/`, `$..`, `${..}` or a substitution, which hide an unknown prefix.
    Anchored,
    /// The first component is a variable or a substitution (`$GH_CONFIG_DIR/hosts.yml`).
    Var,
}

/// The path table. A pattern is matched against the path's components: `**` is any run of
/// them, `*` any one, `#` a process id (`self`, `thread-self`, digits, a variable) and `$`
/// a variable first component. A directory only counts under a recursive reader or when a
/// reader is downstream; `docs/gh/hosts.yml` (relative, unanchored) is not a credential path.
const CREDENTIAL_PATHS: &[(PathClass, Anchor, &str)] = &[
    (PathClass::File, Anchor::Any, "**/.git-credentials"),
    (PathClass::File, Anchor::Any, "**/.secrets/**/*"),
    (PathClass::File, Anchor::Any, "**/.config/gh/hosts.yml"),
    (PathClass::File, Anchor::Anchored, "**/gh/hosts.yml"),
    (PathClass::File, Anchor::Anchored, "**/proc/**/environ"),
    (PathClass::File, Anchor::Anchored, "**/#/environ"),
    (PathClass::File, Anchor::Var, "$/hosts.yml"),
    (PathClass::File, Anchor::Var, "$/environ"),
    (PathClass::Dir, Anchor::Any, "**/.secrets"),
    (PathClass::Dir, Anchor::Any, "**/.config/gh"),
    (PathClass::Dir, Anchor::Anchored, "**/proc"),
    (PathClass::Dir, Anchor::Anchored, "**/proc/#"),
];

fn anchored(path: &str) -> bool {
    path.starts_with(['~', '/', '$', SUB_MARK])
}

fn component_matches(pat: &str, part: &str) -> bool {
    match pat {
        "*" => true,
        "$" => part.starts_with(['$', SUB_MARK]),
        "#" => {
            matches!(part, "self" | "thread-self")
                || part.starts_with(['$', SUB_MARK])
                || part.chars().all(|c| c.is_ascii_digit())
        }
        _ => pat == part,
    }
}

/// Glob over path components. A `**` followed by no other `**` has one possible length, so the
/// table's patterns match in linear time.
fn glob(pat: &[&str], parts: &[&str]) -> bool {
    match pat.split_first() {
        None => parts.is_empty(),
        Some((&"**", rest)) if rest.contains(&"**") => {
            (0..=parts.len()).any(|k| glob(rest, &parts[k..]))
        }
        Some((&"**", rest)) => {
            parts.len() >= rest.len() && glob(rest, &parts[parts.len() - rest.len()..])
        }
        Some((p, rest)) => parts
            .split_first()
            .is_some_and(|(h, t)| component_matches(p, h) && glob(rest, t)),
    }
}

fn path_class(path: &str) -> Option<PathClass> {
    let parts: Vec<&str> = path
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    let mut found = None;
    for &(class, anchor, pat) in CREDENTIAL_PATHS {
        let fits = match anchor {
            Anchor::Any => true,
            Anchor::Anchored => anchored(path),
            Anchor::Var => path.starts_with(['$', SUB_MARK]),
        };
        if fits && glob(&pat.split('/').collect::<Vec<_>>(), &parts) {
            if class == PathClass::File {
                return Some(class);
            }
            found = Some(class);
        }
    }
    found
}

/// What credential a word names: the word, an assignment's value, or a `REV:path` tail.
fn credential_class(word: &str) -> Option<PathClass> {
    if word.contains(char::is_whitespace) {
        return None;
    }
    let mut forms = vec![word];
    forms.extend(word.split_once('=').map(|(_, v)| v));
    forms.extend(word.split_once(':').map(|(_, v)| v));
    forms.extend(word.rsplit_once(':').map(|(_, v)| v));
    let classes: Vec<PathClass> = forms.into_iter().filter_map(path_class).collect();
    classes
        .iter()
        .find(|c| **c == PathClass::File)
        .or(classes.first())
        .copied()
}

/// A file name a credential row ends with (`.git-credentials`, `hosts.yml`, `environ`).
fn credential_leaf(name: &str) -> bool {
    CREDENTIAL_PATHS
        .iter()
        .any(|(class, _, pat)| *class == PathClass::File && pat.rsplit('/').next() == Some(name))
}

/// `find`: an anchored root searched for a credential file name (`find ~ -name hosts.yml`).
fn find_names_credential(args: &[String]) -> bool {
    let roots: Vec<&String> = args
        .iter()
        .skip_while(|a| matches!(a.as_str(), "-H" | "-L" | "-P"))
        .take_while(|a| !a.starts_with('-') && *a != "(" && *a != "!")
        .collect();
    roots.iter().any(|r| anchored(r))
        && args.windows(2).any(|w| {
            matches!(
                w[0].as_str(),
                "-name" | "-iname" | "-path" | "-ipath" | "-wholename" | "-iwholename"
            ) && credential_leaf(w[1].rsplit('/').next().unwrap_or(&w[1]))
        })
}

/// A reader that walks a directory operand.
fn recursive_reader(base: &str, args: &[String]) -> bool {
    match base {
        "rg" | "ag" | "ack" => true,
        "grep" | "egrep" | "fgrep" | "zgrep" => args.iter().any(|a| {
            matches!(
                a.as_str(),
                "--recursive" | "--dereference-recursive" | "--directories=recurse"
            ) || (a.starts_with('-') && !a.starts_with("--") && a.contains(['r', 'R']))
        }),
        _ => false,
    }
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
        // chela#435: `xargs sh -c` takes its script from stdin; alone it is an error.
        return Some(args.get(i).map(String::as_str));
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
        herestrings: outer.herestrings.clone(),
        pipe_in: outer.pipe_in.clone(),
        reader_downstream: outer.reader_downstream,
        ..Cmd::default()
    };
    classify(&cmd, depth, in_launcher)
}

fn value_like(a: &str) -> bool {
    a.starts_with(|c: char| c.is_ascii_digit()) || shell_assignment(a).is_some()
}

/// Launchers whose options are parsed exactly. An option value is never the command (`sudo -p
/// echo cat FILE` runs `cat`); an option outside the table is an unknown shape. Fields, `|`
/// separated: name; short options taking a value, flags, taking an optional attached value
/// (`-i{}`); long options taking a value, flags; operands before the command (`timeout 5`);
/// options whose value is a file the launcher reads (`xargs -a FILE`).
const LAUNCHERS: &[&str] = &[
    "sudo|aCcDghpRrTtUu|AbBEeHiKklNnPSsVv||user other-user group prompt close-from host role \
     type chdir chroot command-timeout login-class auth-type|askpass background bell \
     preserve-env edit help set-home login remove-timestamp reset-timestamp list \
     non-interactive preserve-groups stdin shell version validate|0|",
    "timeout|sk|v||signal kill-after|preserve-status foreground verbose help version|1|",
    "gtimeout|sk|v||signal kill-after|preserve-status foreground verbose help version|1|",
    "nice|n|0123456789||adjustment|help version|0|",
    "env|uCSP|i0v||unset chdir split-string|ignore-environment null debug help version|0|",
    "xargs|IEaPnLsd|0prtx|eil|arg-file delimiter max-args max-lines max-procs max-chars \
     process-slot-var|null interactive no-run-if-empty open-tty exit verbose show-limits help \
     version eof replace|0|a arg-file",
    "parallel|aCdEIjLnNPSs|0kmqrtuvXx|eil|arg-file colsep delimiter jobs max-args max-lines \
     max-procs max-chars sshlogin results joblog tmpdir timeout delay halt memfree load|keep-order \
     quote verbose dry-run null pipe tag eta progress line-buffer group ungroup no-run-if-empty \
     xargs help version|0|a arg-file",
];

/// A row of [`LAUNCHERS`].
struct Launcher<'t> {
    short_value: &'t str,
    short_flag: &'t str,
    short_attached: &'t str,
    long_value: &'t str,
    long_flag: &'t str,
    leading: usize,
    files: &'t str,
}

fn launcher(base: &str) -> Option<Launcher<'static>> {
    let row = LAUNCHERS
        .iter()
        .find(|r| r.split('|').next() == Some(base))?;
    let mut f = row.split('|').skip(1);
    Some(Launcher {
        short_value: f.next()?,
        short_flag: f.next()?,
        short_attached: f.next()?,
        long_value: f.next()?,
        long_flag: f.next()?,
        leading: f.next()?.parse().ok()?,
        files: f.next()?,
    })
}

/// What [`parse_launcher`] reads from a table launcher's options.
#[derive(Default)]
struct Parsed<'a> {
    command: Option<usize>,
    unknown: bool,
    files: Vec<&'a str>,
}

/// The options of table launcher `spec` from `args[k]`: the command index, whether an option is
/// outside the table, and the files its file options name.
fn parse_launcher<'a>(spec: &Launcher<'_>, args: &'a [String], mut k: usize) -> Parsed<'a> {
    let listed = |list: &str, name: &str| list.split_ascii_whitespace().any(|l| l == name);
    let mut out = Parsed::default();
    let mut leading = spec.leading;
    while let Some(a) = args.get(k) {
        k += 1;
        if a == "--" {
            break;
        }
        let mut value = None;
        if let Some(long) = a.strip_prefix("--") {
            let (name, attached) = long
                .split_once('=')
                .map_or((long, None), |(n, v)| (n, Some(v)));
            if listed(spec.long_value, name) {
                value = Some(attached.or_else(|| args.get(k).map(String::as_str)));
                k += usize::from(attached.is_none());
            } else if !listed(spec.long_flag, name) {
                out.unknown = true;
            }
            if listed(spec.files, name) {
                out.files.extend(value.flatten());
            }
        } else if a.len() > 1 && a.starts_with('-') {
            // `-u root`, `-uroot`, `-nu root`: a value-taking letter ends the cluster.
            for (at, ch) in a[1..].char_indices() {
                let rest = &a[2 + at..];
                if spec.short_value.contains(ch) {
                    let v = if rest.is_empty() {
                        k += 1;
                        args.get(k - 1).map(String::as_str)
                    } else {
                        Some(rest)
                    };
                    if spec
                        .files
                        .split(' ')
                        .any(|f| f.len() == 1 && f.starts_with(ch))
                    {
                        out.files.extend(v);
                    }
                    break;
                }
                if spec.short_attached.contains(ch) {
                    break;
                }
                if !spec.short_flag.contains(ch) {
                    out.unknown = true;
                    break;
                }
            }
        } else if shell_assignment(a).is_some() {
        } else if leading > 0 {
            leading -= 1;
        } else {
            out.command = Some(k - 1);
            return out;
        }
    }
    // After `--` the operands still come first (`timeout -- 5 cmd`).
    let mut k = k + leading;
    // `env -- A=1 cmd`: assignments still come before the command.
    k += args[k.min(args.len())..]
        .iter()
        .take_while(|a| shell_assignment(a).is_some())
        .count();
    out.command = (k < args.len()).then_some(k);
    out
}

/// A launcher (`sudo`, `timeout`, `xargs`, `ssh`, ...) runs the command among its operands. The
/// launchers in [`LAUNCHERS`] are parsed exactly; for the others every operand (from `start`)
/// that can start the command is returned: the words after options, option values, numbers and
/// assignments, and after another launcher. The first plain word ends the walk. The flag: a
/// table launcher had an option outside its table.
fn launcher_operands(base: &str, args: &[String], start: usize) -> (Vec<usize>, bool) {
    let mut out = Vec::new();
    let mut unknown = false;
    let mut base = base;
    let mut k = start;
    'chain: loop {
        if let Some(spec) = launcher(base) {
            let parsed = parse_launcher(&spec, args, k);
            unknown |= parsed.unknown;
            let Some(c) = parsed.command else {
                break;
            };
            out.push(c);
            base = shell_basename(&args[c]);
            k = c + 1;
            if launches(base) {
                continue;
            }
            break;
        }
        let mut after_flag = false;
        let mut spare = matches!(base, "flock" | "taskset" | "chrt");
        while let Some(a) = args.get(k) {
            k += 1;
            if a.starts_with('-') {
                after_flag = true;
                continue;
            }
            out.push(k - 1);
            let b = shell_basename(a);
            if launcher(b).is_some() && launches(b) {
                base = b;
                continue 'chain;
            }
            let go_on = after_flag || value_like(a) || launches(b) || std::mem::take(&mut spare);
            if !go_on {
                break;
            }
            after_flag = false;
        }
        break;
    }
    (out, unknown)
}

/// The files a table launcher reads itself: `xargs -a FILE`, `parallel --arg-file FILE`,
/// `parallel cmd :::: FILE`.
fn launcher_files<'a>(base: &str, args: &'a [String]) -> Vec<&'a str> {
    let Some(spec) = launcher(base) else {
        return Vec::new();
    };
    let mut files = parse_launcher(&spec, args, 0).files;
    if base == "parallel" {
        let mut on = false;
        for a in args {
            match a.as_str() {
                "::::" | "::::+" => on = true,
                ":::" | ":::+" => on = false,
                _ if on => files.push(a),
                _ => {}
            }
        }
    }
    files
}

/// Each operand [`launcher_operands`] finds is classified as a command.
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
        // chela#435: a cluster ending in a valued letter takes the next word too (`-4p 22`).
        let mut k = 0;
        while let Some(a) = args.get(k).filter(|a| a.starts_with('-')) {
            let takes = !a.starts_with("--") && a.ends_with(|c: char| valued.contains(c));
            k += 1 + usize::from(takes);
        }
        if let Some(class) = scan(&args[(k + 1).min(args.len())..].join(" "), depth + 1)? {
            return Ok(Some(class));
        }
    }
    let (ops, unknown) = launcher_operands(base, args, start);
    // Each operand is classified with the words after it: a long chain is quadratic. Past
    // `MAX_CHAIN` operands it is refused unread (main decides it too, as the floor).
    if ops.len() > MAX_CHAIN {
        return Err(LexError);
    }
    // An option outside a launcher's table: its operands are not known, so any credential path
    // after it counts.
    if unknown && args[start..].iter().any(|a| credential_class(a).is_some()) {
        return Ok(Some(CREDENTIAL_FILE));
    }
    let mut command_seen = false;
    let mut housekeeping = false;
    let mut parallel = false;
    for &k in &ops {
        let a = &args[k];
        let value_like = value_like(a);
        if let Some(class) = classify_words(&args[k..], outer, depth, Some(false))? {
            return Ok(Some(class));
        }
        // `watch 'cmd args'`: the command is one string.
        if base == "watch" && !command_seen && !value_like && a.contains(char::is_whitespace) {
            if let Some(class) = scan(a, depth + 1)? {
                return Ok(Some(class));
            }
        }
        command_seen |= !value_like;
        // `parallel` runs its words through a shell: what follows it is never housekeeping.
        parallel |= shell_basename(a) == "parallel";
        housekeeping |= !parallel && names_verb(&args[k..]);
    }
    // Option values look like commands (`-u root ls ~/x`): a housekeeping verb anywhere on the
    // walk means the operand is not read, unless what it prints reaches a reader. Otherwise the
    // first command-like word reads the rest, unless a later one has its own operand grammar
    // (`-u root find . -name X`: patterns, not paths); an operand that is itself a credential
    // path (`xargs -a FILE`) is read by the launcher.
    if !housekeeping || outer.reader_downstream {
        let path_at = ops
            .iter()
            .find(|&&k| {
                let b = shell_basename(&args[k]);
                b == "find" || PATTERN_READERS.contains(&b)
            })
            .or_else(|| {
                let run =
                    |&&k: &&usize| !value_like(&args[k]) && !launches(shell_basename(&args[k]));
                ops.iter().find(run)
            })
            .or_else(|| ops.iter().find(|&&k| !value_like(&args[k])));
        if let Some(&k) = path_at {
            if let Some(class) = classify_words(&args[k..], outer, depth, Some(true))? {
                return Ok(Some(class));
            }
        }
        if ops
            .iter()
            .any(|&k| credential_class(&args[k]) == Some(PathClass::File))
        {
            return Ok(Some(CREDENTIAL_FILE));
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

/// chela#435: tools that run a command they are given as a string or among operands with an
/// option grammar of their own (`flock F -c S`, `sg G -c S`, `tmux new -s X cmd`, `unshare -r
/// cmd`, `parallel ::: cmd`). Read on top of the launcher walk, never instead of it.
const STRING_LAUNCHERS: &str = "su sg runuser script flock tmux screen unshare chroot nsenter \
    setpriv parallel watch";

/// Fail closed over a [`STRING_LAUNCHERS`] tool's words: a `-c`/`--command` value and any
/// operand holding shell syntax or a space is a script; `watch` and `parallel` hand their joined
/// words to a shell; the command may start at the first two operands or at either word after an
/// option (the option's value, or the command when it is a flag); `tmux send-keys` types each
/// key into a shell, and `parallel ::: A B` runs each A, B.
fn string_launcher(
    base: &str,
    args: &[String],
    outer: &Cmd,
    depth: u8,
) -> Result<Option<&'static str>, LexError> {
    // A reading may nest others (each word, the joined words, each candidate): past
    // `MAX_STRING_LAUNCHERS` nested readings per check, refused unread. One after another
    // (`tmux ..; tmux ..`) they read disjoint words and are not counted.
    let (active, seen) = STRING_SEEN.get();
    let seen = seen + usize::from(active > 0);
    if seen > MAX_STRING_LAUNCHERS {
        return Err(LexError);
    }
    STRING_SEEN.set((active + 1, seen));
    let read = read_string_launcher(base, args, outer, depth);
    STRING_SEEN.set((active, STRING_SEEN.get().1));
    read
}

fn read_string_launcher(
    base: &str,
    args: &[String],
    outer: &Cmd,
    depth: u8,
) -> Result<Option<&'static str>, LexError> {
    let scan_all = |texts: &mut dyn Iterator<Item = &str>| -> Result<_, LexError> {
        for t in texts {
            // The same depth: `MAX_STRING_LAUNCHERS` bounds this recursion.
            if let Some(class) = scan(t, depth)? {
                return Ok(Some(class));
            }
        }
        Ok(None)
    };
    let opt = |a: &str| a.len() > 1 && a.starts_with('-');
    let operands: Vec<usize> = (0..args.len()).filter(|&k| !opt(&args[k])).collect();
    let mut scripts: Vec<&str> = Vec::new();
    for (k, a) in args.iter().enumerate() {
        let next = args.get(k + 1).map(String::as_str);
        if long_opt(a, &["command"]) {
            scripts.extend(a.split_once('=').map(|(_, v)| v).or(next));
        } else if opt(a) && !a.starts_with("--") {
            if let Some((_, tail)) = a.split_once('c') {
                scripts.extend(if tail.is_empty() { next } else { Some(tail) });
            }
        }
    }
    // `watch` and `parallel` split such a word again, read in their joined words.
    let syntax =
        |a: &&String| a.contains(|c: char| c.is_whitespace() || "&;|<>()$`'\"".contains(c));
    if !matches!(base, "watch" | "parallel") {
        scripts.extend(
            operands
                .iter()
                .map(|&k| &args[k])
                .filter(syntax)
                .map(String::as_str),
        );
    }
    let numeric = |a: &str| {
        value_like(a)
            || a.trim_start_matches('.')
                .starts_with(|c: char| c.is_ascii_digit())
    };
    // `tmux [-L x] send-keys K..`, `parallel [-j 4] ::: A B`: each word after it runs.
    let typed = operands.iter().take(2).position(|&k| match base {
        "tmux" => args[k].starts_with("send"),
        "parallel" => {
            args[k].starts_with(":::") && operands[..1].iter().all(|&j| j == k || numeric(&args[j]))
        }
        _ => false,
    });
    if let Some(p) = typed {
        let words = operands[p + 1..].iter().map(|&k| args[k].as_str());
        scripts.extend(words.take_while(|w| !w.starts_with(":::")));
    }
    let joined = operands
        .iter()
        .find(|&&k| !numeric(&args[k]))
        .filter(|_| matches!(base, "watch" | "parallel"))
        .map(|&k| args[k..].join(" "));
    scripts.extend(joined.as_deref());
    if let Some(class) = scan_all(&mut scripts.into_iter())? {
        return Ok(Some(class));
    }
    let mut starts: Vec<usize> = operands.iter().take(2).copied().collect();
    for k in (0..args.len()).filter(|&k| opt(&args[k])) {
        starts.extend((k + 1..args.len().min(k + 3)).filter(|j| !opt(&args[*j])));
    }
    starts.sort_unstable();
    starts.dedup();
    if starts.len() > MAX_CHAIN {
        return Err(LexError);
    }
    // A launcher among them is walked, at most twice, so the work stays linear; the rest are
    // read for a printer (their paths are read by the launcher walk or as the tool's own).
    let mut walked = 0;
    for &k in &starts {
        let walk = launches(shell_basename(&args[k])) && walked < 2;
        walked += usize::from(walk);
        let mode = if walk { None } else { Some(false) };
        if let Some(class) = classify_words(&args[k..], outer, depth, mode)? {
            return Ok(Some(class));
        }
    }
    Ok(None)
}

/// Readers whose first operand is a pattern, not a path.
const PATTERN_READERS: &[&str] = &["grep", "egrep", "fgrep", "rg", "ag", "ack"];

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
            _ if PATTERN_READERS.contains(&base) && !a.starts_with('-') && !pattern_taken => {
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
    git_sub_at(args).map(|k| args[k].as_str())
}

/// The index of the git subcommand in `args` (see [`git_subcommand`]).
fn git_sub_at(args: &[String]) -> Option<usize> {
    let mut k = 0;
    while let Some(a) = args.get(k) {
        match a.as_str() {
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--exec-path" => k += 1,
            _ if a.starts_with('-') => {}
            _ => return Some(k),
        }
        k += 1;
    }
    None
}

/// Global long options of git that take no value (or are skipped with theirs by [`git_sub_at`]).
const GIT_GLOBAL_FLAGS: &str = "no-pager paginate bare no-replace-objects literal-pathspecs \
    glob-pathspecs noglob-pathspecs icase-pathspecs no-optional-locks no-advice no-lazy-fetch \
    version help html-path man-path info-path exec-path git-dir work-tree namespace";

/// A pathspec past its magic: `:(literal)F`, `:(glob,icase)F`, `:!F`, `:^F`, `:/F`, `:/!:F`.
fn pathspec(a: &str) -> &str {
    let Some(rest) = a.strip_prefix(':') else {
        return a;
    };
    let rest = match rest.strip_prefix('(') {
        Some(long) => long.split_once(')').map_or("", |(_, r)| r),
        None => rest.trim_start_matches(['/', '!', '^']),
    };
    rest.strip_prefix(':').unwrap_or(rest)
}

/// Git subcommands that print names, never content, unless an option shows hunks or a diff.
const GIT_QUIET: &str = "add stage rm mv status check-ignore commit reset restore ls-files";

/// c1.4: records in [`GIT_STEPS`] what git command `args` does: name a credential path (stage,
/// unstage or move it) and print content (`diff --cached`, `show`, `log -p`, `add -p`, any
/// subcommand outside [`GIT_QUIET`]). Both in one check: the credential reaches the output.
/// No subcommand (`xargs git`, `echo diff | parallel git`: it comes from stdin) counts as
/// printing, and so does a global long option outside [`GIT_GLOBAL_FLAGS`] (it may take the
/// next word, so the subcommand is not known). A repository named by `-C`, `--git-dir` or
/// `--work-tree` counts as naming, and a pathspec is read past its magic (`:(literal)F`).
fn note_git(args: &[String]) {
    let at = git_sub_at(args).unwrap_or(args.len());
    let (pre, sub, tail) = (
        &args[..at],
        args.get(at).map_or("", String::as_str),
        args.get(at + 1..).unwrap_or(&[]),
    );
    let repo = pre.windows(2).any(|w| {
        matches!(w[0].as_str(), "-C" | "--git-dir" | "--work-tree")
            && credential_class(&w[1]).is_some()
    }) || pre.iter().any(|a| {
        (a.starts_with("--git-dir=") || a.starts_with("--work-tree="))
            && credential_class(a).is_some()
    });
    let names = repo
        || (sub != "check-ignore"
            && tail.iter().any(|a| {
                // Any case: `:(icase)` magic, or a case-insensitive file system.
                credential_class(a)
                    .or_else(|| credential_class(&pathspec(a).to_ascii_lowercase()))
                    .is_some()
            }));
    let unknown = pre.iter().any(|a| {
        a.starts_with("--")
            && !a.contains('=')
            && !GIT_GLOBAL_FLAGS
                .split_ascii_whitespace()
                .any(|f| a[2..] == *f)
    });
    let shows = unknown
        || !GIT_QUIET.split_ascii_whitespace().any(|q| q == sub)
        || tail.iter().any(|a| {
            long_opt(a, &["patch", "interactive", "edit", "verbose"])
                || (!a.starts_with("--")
                    && a.len() > 1
                    && a.starts_with('-')
                    && a[1..].contains(['p', 'i', 'e', 'v']))
        });
    let (named, shown) = GIT_STEPS.get();
    GIT_STEPS.set((named || names, shown || shows));
}

/// chela#435: charges `n` bytes of literal stdin read again by one more reader; false past
/// `MAX_LITERAL_BYTES` per check (the reader then treats the text as unknown: refused).
fn literal_budget(n: usize) -> bool {
    let used = LITERAL_READ.get().saturating_add(n);
    LITERAL_READ.set(used);
    used <= MAX_LITERAL_BYTES
}

/// The class of the script a shell reads from its pipe: each literal reading, and a script
/// nobody can read ahead of time is refused.
fn pipe_script(cmd: &Cmd, depth: u8) -> Result<Option<&'static str>, LexError> {
    match &cmd.pipe_in {
        Pipe::Literal(texts, known) => {
            for text in texts.iter() {
                // Every reader of one literal lexes it again: the bytes are budgeted per check.
                if !literal_budget(text.len()) {
                    return Err(LexError);
                }
                if let Some(class) = scan(text, depth + 1)? {
                    return Ok(Some(class));
                }
            }
            if *known {
                Ok(None)
            } else {
                Err(LexError)
            }
        }
        Pipe::Unknown => Err(LexError),
        Pipe::No => Ok(None),
    }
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
    if base == "git" {
        note_git(args);
    }
    // chela#435 (#549 follow-up): `cd ~/.config/gh && git add x`, `GIT_DIR=~/.config/gh git ..`:
    // the repository is a credential directory, so what git stages there is a credential.
    let repo_var = |w: &String| {
        (w.starts_with("GIT_DIR=") || w.starts_with("GIT_WORK_TREE="))
            && credential_class(w).is_some()
    };
    if (matches!(base, "cd" | "pushd") && args.iter().any(|a| credential_class(a).is_some()))
        || cmd.words.iter().any(repo_var)
    {
        GIT_STEPS.set((true, GIT_STEPS.get().1));
    }
    // `parallel git ::: diff`, `xargs -I{} git {}`: the git these run, its subcommand unknown.
    // Only the first `git` (a later one is its argument; a note per word is quadratic), and not
    // for each operand of a launcher walk (`xargs xargs .. git`), only for the one it reads.
    if matches!(base, "xargs" | "parallel") && in_launcher != Some(false) {
        if let Some(k) = args.iter().position(|a| shell_basename(a) == "git") {
            // chela#435: the words xargs reads are git's too (`echo -v | xargs git status`);
            // unknown ones may be a showing option.
            let mut tail = args[k + 1..].to_vec();
            let words = |t: &String| t.split_whitespace().map(String::from).collect::<Vec<_>>();
            match &cmd.pipe_in {
                Pipe::Literal(texts, known) => {
                    if literal_budget(texts.iter().map(String::len).sum()) {
                        tail.extend(texts.iter().flat_map(words));
                    } else {
                        tail.push("--verbose".into());
                    }
                    if !known {
                        tail.push("--verbose".into());
                    }
                }
                Pipe::Unknown => tail.push("--verbose".into()),
                Pipe::No => {}
            }
            tail.extend(cmd.stdin.iter().flat_map(words));
            if !cmd.redirs.is_empty() {
                tail.push("--verbose".into());
            }
            note_git(&tail);
        }
    }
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
    // chela#435: in a compound body that reads a pipe, a script built from a variable
    // (`while read l; do sh -c "$l"; done`) is that pipe's text.
    let from_data = |text: &str| cmd.in_body && text.contains(['$', SUB_MARK]);
    if base == "eval" {
        let text = args.join(" ");
        if let Some(class) = scan(&text, depth + 1)? {
            return Ok(Some(class));
        }
        if from_data(&text) {
            if let Some(class) = pipe_script(cmd, depth)? {
                return Ok(Some(class));
            }
        }
    }
    if is_shell(base) {
        match shell_script(args) {
            Some(Some(s)) => {
                if let Some(class) = scan(s, depth + 1)? {
                    return Ok(Some(class));
                }
                if from_data(s) {
                    if let Some(class) = pipe_script(cmd, depth)? {
                        return Ok(Some(class));
                    }
                }
            }
            Some(None) => {
                for s in &cmd.stdin {
                    if let Some(class) = scan(s, depth + 1)? {
                        return Ok(Some(class));
                    }
                }
                if let Some(class) = pipe_script(cmd, depth)? {
                    return Ok(Some(class));
                }
            }
            None => {}
        }
    }
    // The path check belongs to the command a launcher runs, which the walk above classified.
    let launcher = !is_shell(base)
        && base != "find"
        && (launches(base) || matches!(base, "ssh" | "su" | "busybox"));
    let mut exec_reads = false;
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
                exec_reads |= !names_only(&args[i + 1..end]);
                i = end;
            }
            i += 1;
        }
    } else if in_launcher.is_none() && launcher {
        if let Some(class) = classify_launcher(base, args, cmd, depth)? {
            return Ok(Some(class));
        }
    }
    // A `find` that hands its matches to a reader names credential files by its patterns.
    let find_reads = base == "find" && (cmd.reader_downstream || exec_reads);
    let tainted = cmd.reader_downstream;
    // A credential directory counts under a recursive reader or when a reader is downstream.
    let walks = find_reads || recursive_reader(base, args) || tainted;
    let names = |w: &str| match credential_class(w) {
        Some(PathClass::File) => true,
        Some(PathClass::Dir) => walks,
        None => false,
    };
    // Inside a launcher walk only the first operand sees the path words: later ones are its own
    // arguments. A verb that only names a path still counts when what it prints is read.
    let own = !launcher && in_launcher != Some(false);
    let reads = own && (tainted || !names_verb(&words));
    let hit = (reads
        && words
            .iter()
            .take(1)
            .chain(path_words(base, args, find_reads))
            .any(|w| names(w)))
        || (own && find_reads && find_names_credential(args))
        // `sudo -u root grep -r x ~/.secrets`: the walk sees grep as an operand, not the reader.
        || (!launcher
            && recursive_reader(base, args)
            && path_words(base, args, false)
                .iter()
                .any(|w| credential_class(w).is_some()))
        || cmd
            .redirs
            .iter()
            .any(|w| credential_class(w) == Some(PathClass::File))
        // `xargs cat <<< ~/.git-credentials`: the here-string is the reader's list of files.
        || (cmd
            .herestrings
            .iter()
            .flat_map(|s| s.split_whitespace())
            .any(|w| credential_class(w).is_some())
            && xargs_run(&cmd.words).is_some_and(|run| !names_only(run)))
        // `xargs -a ~/.git-credentials echo`: xargs reads the file itself.
        // `xargs -a FILE`, `parallel :::: FILE`: the launcher reads FILE itself. A launcher's
        // xargs is classified as its own command, from the walk above.
        || launcher_files(base, args)
            .iter()
            .any(|f| credential_class(f).is_some());
    if hit {
        return Ok(Some(CREDENTIAL_FILE));
    }
    if in_launcher != Some(true) && STRING_LAUNCHERS.split(' ').any(|s| s == base) {
        return string_launcher(base, args, cmd, depth);
    }
    Ok(None)
}

/// The one shape in which a credential name may appear outside a reader: the whole command is a
/// `;`/`&&` sequence of `echo`/`printf` with literal words writing (`>>`, `>`) to a file named
/// `.gitignore`, and `git add|rm|check-ignore` with no option but `--` (`git add .gitignore`). Nothing else: no
/// pipe, substitution, expansion, group, glob, fd, alias or assignment.
fn gitignore_shape(command: &str) -> bool {
    let Some(segments) = literal_segments(command) else {
        return false;
    };
    let mut ignored = false;
    for words in &segments {
        let text = |k: usize| words.get(k).map(|(w, _)| w.as_str());
        let ok = match text(0) {
            Some("echo" | "printf") => {
                // Exactly one unquoted `>`, last: `> FILE`, `>> FILE`, `>>FILE`.
                let redirs: Vec<usize> = (0..words.len()).filter(|&k| words[k].1).collect();
                let target = match redirs[..] {
                    [k] => {
                        let w = &words[k].0;
                        let op = if w.starts_with(">>") {
                            2
                        } else {
                            usize::from(w.starts_with('>'))
                        };
                        let rest = &w[op..];
                        match (op, rest.is_empty()) {
                            (0, _) => None,
                            (_, true) => text(k + 1).filter(|_| k + 2 == words.len()),
                            (_, false) => {
                                Some(rest).filter(|r| k + 1 == words.len() && !r.contains('>'))
                            }
                        }
                    }
                    _ => None,
                };
                // Bare relative names only (`~/x`, `/x`, `../x` are not ignore patterns), and no
                // escape or format: `printf` takes exactly `'%s\n'`.
                let format = text(0) == Some("printf");
                let bare =
                    words[1..]
                        .iter()
                        .enumerate()
                        .filter(|(_, w)| !w.1)
                        .all(|(k, (w, _))| {
                            target == Some(w.as_str())
                                || (format && k == 0 && w == "%s\\n")
                                || (bare_name(w) && !w.contains(['\\', '%']))
                        });
                let bare = bare && (!format || text(1) == Some("%s\\n"));
                bare && target
                    .is_some_and(|t| bare_name(t) && t.rsplit('/').next() == Some(".gitignore"))
            }
            Some("git") => {
                let args: Vec<&str> = words[1..].iter().map(|(w, _)| w.as_str()).collect();
                let plain = !words.iter().any(|w| w.1);
                plain
                    && match args.split_first() {
                        Some((&("add" | "rm" | "check-ignore"), rest)) => rest
                            .iter()
                            .all(|a| *a == "--" || (!a.starts_with('-') && bare_name(a))),
                        _ => false,
                    }
            }
            _ => false,
        };
        if !ok {
            return false;
        }
        ignored |= text(0) != Some("git");
    }
    ignored
}

/// A relative name that stays below the working directory: no `~`, leading `/` or `..`.
fn bare_name(w: &str) -> bool {
    !(w.starts_with(['~', '/']) || w.contains(".."))
}

/// `command` as `;`/`&&` segments of literal words, each with whether it holds an unquoted `>`.
/// `None` for anything but literal words: an expansion, glob, pipe, group, fd or backslash.
fn literal_segments(command: &str) -> Option<Vec<Vec<(String, bool)>>> {
    let mut segments = vec![Vec::new()];
    let mut word: Option<(String, bool)> = None;
    let mut chars = command.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => {
                segments.last_mut()?.extend(word.take());
                continue;
            }
            ';' | '&' => {
                if c == '&' && chars.next() != Some('&') {
                    return None;
                }
                segments.last_mut()?.extend(word.take());
                segments.push(Vec::new());
                continue;
            }
            _ => {}
        }
        let w = word.get_or_insert_with(Default::default);
        match c {
            '\'' => loop {
                match chars.next()? {
                    '\'' => break,
                    '>' => return None,
                    ch => w.0.push(ch),
                }
            },
            '"' => loop {
                match chars.next()? {
                    '"' => break,
                    '>' | '$' | '`' | '\\' | '!' => return None,
                    ch => w.0.push(ch),
                }
            },
            '>' => {
                w.0.push(c);
                w.1 = true;
            }
            _ if c.is_alphanumeric() || "-_./~%:+=,@".contains(c) => w.0.push(c),
            _ => return None,
        }
    }
    segments.last_mut()?.extend(word);
    // No empty segment and no assignment as the command word.
    let fine = segments
        .iter()
        .all(|s| s.first().is_some_and(|(w, r)| !r && !w.contains('=')));
    fine.then_some(segments)
}

/// `command` lower-cased (ASCII), but for words that start with `-`: an option's case is its
/// meaning (`env -P`, `grep -E`).
fn lower_case(command: &str) -> String {
    let mut option = false;
    let mut prev = ' ';
    let mut out = String::with_capacity(command.len());
    for c in command.chars() {
        if prev.is_whitespace() {
            option = c == '-';
        }
        out.push(if option { c } else { c.to_ascii_lowercase() });
        prev = c;
    }
    out
}

/// This policy's own class for `command` (the floor is applied by the caller).
fn head_class(command: &str) -> Option<&'static str> {
    GIT_STEPS.set((false, false));
    STRING_SEEN.set((0, 0));
    LITERAL_READ.set(0);
    let class = scan(command, 0).unwrap_or(Some(UNPARSABLE));
    // c1.4: a credential path staged and the index or history printed (`git add F &&
    // git diff --cached`), in any order and at any depth of the one command.
    class.or((GIT_STEPS.get() == (true, true)).then_some(CREDENTIAL_FILE))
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
    fn check(&self, tool_name: &str, input: &Value, ctx: Option<&PolicyContext>) -> PolicyDecision {
        if !is_command_tool(tool_name) {
            return PolicyDecision::Allow;
        }
        // An empty or non-string command is GitSafetyPolicy's refusal; do not double-deny.
        let Some(command) = input
            .get("command")
            .and_then(Value::as_str)
            .filter(|c| !c.is_empty())
        else {
            return legacy::CredentialCommandPolicy.check(tool_name, input, ctx);
        };
        let shape = command.len() <= MAX_SCAN_BYTES && gitignore_shape(command);
        // Anything that cannot be read completely is refused, whatever it holds.
        let class = if command.len() > MAX_SCAN_BYTES {
            Some(UNPARSABLE)
        } else if shape {
            None
        } else {
            // chela#435: a case-insensitive file system (macOS) runs `ENV` and opens
            // `~/.GIT-CREDENTIALS`, so the lower-cased spelling is read too; either refuses.
            let lower = lower_case(command);
            let spellings = [command, lower.as_str()];
            let n = if lower == command { 1 } else { 2 };
            spellings[..n].iter().find_map(|c| head_class(c))
        };
        match class {
            // chela#435: main's decision is the floor. What the frozen copy refuses stays
            // refused, except the one `.gitignore` shape. It runs only when this policy would
            // allow (c1.2): a refusal here never pays main's slower launcher walk.
            None if shape => PolicyDecision::Allow,
            None => legacy::CredentialCommandPolicy.check(tool_name, input, ctx),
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
