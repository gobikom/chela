//! chela-tui — Rich TUI client over chela's stream-json (epic chela#651, T1).
//!
//! Inline ratatui viewport: the transcript goes into the terminal's own scrollback via
//! `insert_before`; only the bottom viewport redraws. `--plain`, or stdin/stdout that is
//! not a terminal, `exec`s `chela --interactive` with the same arguments, so the plain
//! REPL runs unchanged and no TUI byte is written first (see `plain`).

mod events;
mod input;
mod plain;
mod thai;
mod wrap;

use std::fs::File;
use std::io::{BufRead, BufReader, IsTerminal, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers, KeyboardEnhancementFlags, PopKeyboardEnhancementFlags,
    PushKeyboardEnhancementFlags,
};
use ratatui::crossterm::{execute, terminal};
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph};
use ratatui::{DefaultTerminal, Frame, TerminalOptions, Viewport};

const HELP: &str = "\
usage: chela-tui [OPTIONS] [-- <chela args>]
  (default)            drive `chela --interactive --output-format stream-json`
  --replay <file>      replay recorded stream-json (zero cost) [--delay-ms N]
  --plain              exec `chela --interactive` with the remaining arguments (no TUI);
                       the same happens when stdin or stdout is not a terminal
  --sara-am on|off     display-only U+0E33 -> U+0E4D U+0E32 (default on; Terminal.app fix)
env:
  CHELA_BIN            chela binary (default: chela on PATH)
  CHELA_TUI_SARA_AM    on|off, same as --sara-am (the flag wins)";
const VIEWPORT_ROWS: u16 = 7; // strip 1 + input box 5 + status 1
const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

enum Msg {
    Line(String),
    Note(String),
    /// chela's stdout ended (exit, crash or read error): the session is over.
    Closed(String),
}

enum Mode {
    Live(Vec<String>),
    Replay(String, u64),
}

fn parse_args(args: Vec<String>) -> Result<(Mode, Option<bool>), String> {
    let mut it = args.into_iter();
    let mut mode = Mode::Live(Vec::new());
    let mut sara = None;
    let mut delay = 250u64;
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--replay" => mode = Mode::Replay(it.next().ok_or("--replay needs a file")?, 0),
            "--delay-ms" => {
                delay = it
                    .next()
                    .and_then(|d| d.parse().ok())
                    .ok_or("--delay-ms needs a number")?
            }
            "--sara-am" => match it.next().as_deref() {
                Some("on") => sara = Some(true),
                Some("off") => sara = Some(false),
                _ => return Err("--sara-am takes on|off".into()),
            },
            "--" => match mode {
                Mode::Live(ref mut extra) => extra.extend(it.by_ref()),
                Mode::Replay(..) => return Err("`--` does not follow --replay".into()),
            },
            "-h" | "--help" => return Err(String::new()),
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    if let Mode::Replay(_, ref mut d) = mode {
        *d = delay;
    }
    Ok((mode, sara))
}

/// One line, lossy on invalid UTF-8. `Ok(None)` is EOF; an `Err` is a real read error and is
/// never conflated with EOF (the old `lines().map_while(Result::ok)` did exactly that).
fn read_line_lossy(r: &mut impl BufRead, buf: &mut Vec<u8>) -> std::io::Result<Option<String>> {
    buf.clear();
    if r.read_until(b'\n', buf)? == 0 {
        return Ok(None);
    }
    while matches!(buf.last(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
    Ok(Some(String::from_utf8_lossy(buf).into_owned()))
}

/// Per-user, per-process stderr log for the spawned chela, created exclusively (no symlink
/// follow, no clobber) with mode 0600 under `CHELA_HOME`, the XDG state dir, or `$TMPDIR`.
fn open_stderr_log() -> std::io::Result<(File, PathBuf)> {
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let dir = env("CHELA_HOME")
        .or_else(|| env("XDG_STATE_HOME").map(|d| d.join("chela")))
        .or_else(|| env("HOME").map(|d| d.join(".local/state/chela")))
        .unwrap_or_else(std::env::temp_dir);
    let mut db = std::fs::DirBuilder::new();
    db.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut db, 0o700);
    db.create(&dir).map_err(|e| {
        std::io::Error::new(e.kind(), format!("cannot create {}: {e}", dir.display()))
    })?;
    let path = dir.join(format!("tui-stderr-{}.log", std::process::id()));
    let mut oo = std::fs::OpenOptions::new();
    oo.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut oo, 0o600);
    let file = oo.open(&path).map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!("cannot create stderr log {}: {e}", path.display()),
        )
    })?;
    Ok((file, path))
}

type Spawned = (Child, ChildStdin, PathBuf);

fn spawn_source(mode: &Mode, tx: Sender<Msg>) -> std::io::Result<Option<Spawned>> {
    match mode {
        Mode::Replay(path, delay) => {
            let file = File::open(path).map_err(|e| {
                std::io::Error::new(e.kind(), format!("cannot open replay {path}: {e}"))
            })?;
            let delay = Duration::from_millis(*delay);
            std::thread::spawn(move || {
                let (mut r, mut buf) = (BufReader::new(file), Vec::new());
                loop {
                    match read_line_lossy(&mut r, &mut buf) {
                        Ok(Some(line)) if line.trim().is_empty() => {}
                        Ok(Some(line)) => {
                            if tx.send(Msg::Line(line)).is_err() {
                                return;
                            }
                            std::thread::sleep(delay);
                        }
                        Ok(None) => {
                            let _ = tx.send(Msg::Note("replay finished — ctrl+c to quit".into()));
                            return;
                        }
                        Err(e) => {
                            let _ =
                                tx.send(Msg::Note(format!("replay truncated: read error: {e}")));
                            return;
                        }
                    }
                }
            });
            Ok(None)
        }
        Mode::Live(extra) => {
            let (log_file, log) = open_stderr_log()?;
            let bin = plain::chela_bin();
            let mut child = Command::new(&bin)
                .args(["--interactive", "--output-format", "stream-json"])
                .args(extra)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::from(log_file))
                .spawn()
                .map_err(|e| std::io::Error::new(e.kind(), format!("cannot start {bin}: {e}")))?;
            let stdout = child.stdout.take().expect("piped");
            let stdin = child.stdin.take().expect("piped");
            let shown = log.display().to_string();
            std::thread::spawn(move || {
                let (mut r, mut buf) = (BufReader::new(stdout), Vec::new());
                let why = loop {
                    match read_line_lossy(&mut r, &mut buf) {
                        Ok(Some(line)) => {
                            if tx.send(Msg::Line(line)).is_err() {
                                return;
                            }
                        }
                        Ok(None) => break "output closed".to_string(),
                        Err(e) => break format!("read error: {e}"),
                    }
                };
                let _ = tx.send(Msg::Closed(format!(
                    "chela is no longer running ({why}); stderr: {shown} — ctrl+c to quit"
                )));
            });
            Ok(Some((child, stdin, log)))
        }
    }
}

/// Restores the terminal on every exit from `run`, including `?` and unwinding.
struct TermGuard {
    kbd: bool,
}

impl Drop for TermGuard {
    fn drop(&mut self) {
        let mut out = std::io::stdout();
        if self.kbd {
            let _ = execute!(out, PopKeyboardEnhancementFlags);
        }
        let _ = execute!(out, DisableBracketedPaste);
        ratatui::restore();
    }
}

struct App {
    live: events::Live,
    input: input::Input,
    live_mode: bool,
    closed: bool,
    pending: Vec<events::Logical>,
    tick: usize,
    quit: bool,
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    if let Some(plain_args) = plain::plain_args(&argv, tty) {
        let err = plain::exec_chela(&plain_args);
        eprintln!("chela-tui: cannot run {}: {err}", plain::chela_bin());
        std::process::exit(127);
    }
    let (mode, sara) = match parse_args(argv) {
        Ok(p) => p,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("error: {e}\n");
            }
            eprintln!("{HELP}");
            std::process::exit(2);
        }
    };
    if std::env::var("CHELA_TUI_SARA_AM").as_deref() == Ok("off") {
        thai::set_sara_am_fix(false);
    }
    if let Some(on) = sara {
        thai::set_sara_am_fix(on);
    }
    if let Err(e) = run(mode) {
        eprintln!("chela-tui: {e}");
        std::process::exit(1);
    }
}

fn run(mode: Mode) -> std::io::Result<()> {
    let (tx, rx) = mpsc::channel();
    let mut child = spawn_source(&mode, tx)?;
    let mut terminal = ratatui::init_with_options(TerminalOptions {
        viewport: Viewport::Inline(VIEWPORT_ROWS),
    });
    let mut guard = TermGuard { kbd: false };
    let kbd_enhanced = terminal::supports_keyboard_enhancement().unwrap_or(false);
    let mut out = std::io::stdout();
    execute!(out, EnableBracketedPaste)?;
    if kbd_enhanced {
        execute!(
            out,
            PushKeyboardEnhancementFlags(KeyboardEnhancementFlags::DISAMBIGUATE_ESCAPE_CODES)
        )?;
        guard.kbd = true;
    }
    let mut app = App {
        live: events::Live::default(),
        input: input::Input::default(),
        live_mode: matches!(mode, Mode::Live(_)),
        closed: false,
        pending: Vec::new(),
        tick: 0,
        quit: false,
    };
    let result = event_loop(
        &mut terminal,
        &mut app,
        &rx,
        child.as_mut().map(|(_, stdin, _)| stdin),
    );
    drop(guard); // terminal restored before anything is printed below
    let mut died = None;
    if let Some((mut c, stdin, log)) = child {
        drop(stdin);
        if let Ok(Some(status)) = c.try_wait() {
            if !status.success() {
                died = Some(format!(
                    "chela exited with {status}; stderr: {}",
                    log.display()
                ));
            }
        }
        let _ = c.kill();
        let _ = c.wait();
        if std::fs::metadata(&log)
            .map(|m| m.len() == 0)
            .unwrap_or(false)
        {
            let _ = std::fs::remove_file(&log);
        }
    }
    result?;
    match died {
        Some(msg) => Err(std::io::Error::other(msg)),
        None => Ok(()),
    }
}

fn event_loop(
    terminal: &mut DefaultTerminal,
    app: &mut App,
    rx: &Receiver<Msg>,
    mut stdin: Option<&mut ChildStdin>,
) -> std::io::Result<()> {
    let mut last_tick = Instant::now();
    while !app.quit {
        for msg in rx.try_iter().take(500) {
            match msg {
                Msg::Line(l) => {
                    let lines = events::apply(&l, &mut app.live);
                    app.pending.extend(lines);
                }
                Msg::Note(n) => app.pending.push(vec![Span::styled(n, events::dim())]),
                Msg::Closed(n) => {
                    app.closed = true;
                    app.live.busy = false;
                    app.live.tool = None;
                    app.pending.push(vec![Span::styled(n, events::dim())]);
                }
            }
        }
        flush(terminal, app)?;
        if last_tick.elapsed() >= Duration::from_millis(100) {
            app.tick += 1;
            last_tick = Instant::now();
        }
        terminal.draw(|f| draw(f, app))?;
        if event::poll(Duration::from_millis(15))? {
            match event::read()? {
                Event::Key(k) if k.kind == KeyEventKind::Press => {
                    on_key(k, app, stdin.as_deref_mut())?
                }
                Event::Paste(p) => app
                    .input
                    .insert(&p.replace("\r\n", "\n").replace('\r', "\n")),
                _ => {}
            }
        }
    }
    flush(terminal, app)
}

fn flush(terminal: &mut DefaultTerminal, app: &mut App) -> std::io::Result<()> {
    if app.pending.is_empty() {
        return Ok(());
    }
    let width = terminal.size()?.width;
    let rows: Vec<Line<'static>> = app
        .pending
        .drain(..)
        .map(|l| {
            l.into_iter()
                .map(|s| Span::styled(thai::display(&s.content).into_owned(), s.style))
                .collect::<Vec<_>>()
        })
        .flat_map(|l| wrap::wrap(&l, width))
        .collect();
    for chunk in rows.chunks(200) {
        terminal.insert_before(chunk.len() as u16, |buf| {
            for (i, row) in chunk.iter().enumerate() {
                buf.set_line(0, i as u16, row, buf.area.width);
            }
        })?;
    }
    Ok(())
}

fn on_key(k: KeyEvent, app: &mut App, stdin: Option<&mut ChildStdin>) -> std::io::Result<()> {
    let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
    match k.code {
        KeyCode::Char('c') if ctrl => app.quit = true,
        KeyCode::Char('d') if ctrl && app.input.is_empty() => app.quit = true,
        KeyCode::Char('j') if ctrl => app.input.insert("\n"),
        KeyCode::Enter
            if k.modifiers
                .intersects(KeyModifiers::SHIFT | KeyModifiers::ALT) =>
        {
            app.input.insert("\n")
        }
        KeyCode::Enter => submit(app, stdin)?,
        KeyCode::Char(c) => app.input.insert(c.encode_utf8(&mut [0; 4])),
        KeyCode::Backspace => app.input.backspace(),
        KeyCode::Left => app.input.left(),
        KeyCode::Right => app.input.right(),
        KeyCode::Home => app.input.home(),
        KeyCode::End => app.input.end(),
        _ => {}
    }
    Ok(())
}

/// chela#844 W3-2 (B9): the ONLY lines chela-tui intercepts for itself are
/// /exit and /quit — every other line, `/compact …` included, is forwarded to
/// the child `chela --interactive` verbatim, where the REPL's own classifier
/// decides. Pure so the contract has a test that needs no live child.
fn intercepted_by_tui(text: &str) -> bool {
    let trimmed = text.trim();
    trimmed == "/exit" || trimmed == "/quit"
}

fn submit(app: &mut App, stdin: Option<&mut ChildStdin>) -> std::io::Result<()> {
    if app.input.is_empty() {
        return Ok(());
    }
    let text = app.input.take();
    if intercepted_by_tui(&text) {
        app.quit = true;
        return Ok(());
    }
    app.pending.push(vec![
        Span::styled(
            "❯ ",
            Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        ),
        Span::raw(text.clone()),
    ]);
    match stdin {
        // `chela --interactive` reads ONE prompt per line: newlines are flattened.
        // Multi-line prompts need the framed input (P1a); T3 wires it.
        Some(_) if app.closed => app.pending.push(vec![Span::styled(
            "  (chela is not running; prompt not sent)",
            events::dim(),
        )]),
        Some(w) => match writeln!(w, "{}", text.replace('\n', " ")).and_then(|_| w.flush()) {
            Ok(()) => app.live.busy = true,
            Err(e) => {
                app.live.busy = false;
                app.pending.push(vec![Span::styled(
                    format!("  (could not send to chela: {e})"),
                    events::dim(),
                )]);
            }
        },
        None => app.pending.push(vec![Span::styled(
            "  (replay: prompt not sent)",
            events::dim(),
        )]),
    }
    app.pending.push(vec![]);
    Ok(())
}

fn draw(f: &mut Frame, app: &mut App) {
    let [strip, input_area, status] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(5),
        Constraint::Length(1),
    ])
    .areas(f.area());
    let dim = events::dim();

    let mut strip_line = match (&app.live.tool, app.live.busy) {
        (Some((name, at)), _) => vec![
            Span::styled(
                format!("{} ", SPINNER[app.tick % SPINNER.len()]),
                Style::new().fg(Color::Cyan),
            ),
            Span::raw(name.clone()),
            Span::styled(format!(" {}s", at.elapsed().as_secs()), dim),
        ],
        (None, true) => vec![Span::styled(
            format!("{} working", SPINNER[app.tick % SPINNER.len()]),
            Style::new().fg(Color::Cyan),
        )],
        (None, false) => vec![Span::styled("○ idle", dim)],
    };
    strip_line.push(Span::styled(
        format!(
            "   turn {} · ${:.2} · events {}",
            app.live.turn, app.live.cost, app.live.events
        ),
        dim,
    ));
    f.render_widget(Paragraph::new(Line::from(strip_line)), strip);

    let (lines, row, col) = app.input.view();
    let first = row.saturating_sub(2);
    // Display form only; the prompt sent to chela keeps U+0E33. Cell count is identical,
    // so the cursor column computed on the real text still applies.
    let shown: Vec<Line> = lines
        .iter()
        .skip(first)
        .take(3)
        .map(|l| Line::raw(thai::display(l).into_owned()))
        .collect();
    let block = Block::bordered()
        .border_style(Style::new().fg(Color::Cyan))
        .title(Span::styled(
            " ❯ ",
            Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        ));
    let inner = block.inner(input_area);
    f.render_widget(Paragraph::new(shown).block(block), input_area);
    let col = (col as u16).min(inner.width.saturating_sub(1));
    f.set_cursor_position((inner.x + col, inner.y + (row - first) as u16));

    let model = if app.live.model.is_empty() {
        "—"
    } else {
        app.live.model.as_str()
    };
    let mode = if app.live_mode { "live" } else { "replay" };
    let status_line = Line::from(vec![
        Span::styled(
            "chela-tui ",
            Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!("· {mode} · {model} · enter send · ctrl+j newline · ctrl+c quit"),
            dim,
        ),
    ]);
    f.render_widget(Paragraph::new(status_line), status);
}

#[cfg(test)]
mod tests {
    use super::intercepted_by_tui;

    /// chela#844 W3-2 (B9): `/compact …` must NOT be intercepted — it is
    /// forwarded to the child chela's stdin verbatim, where the REPL's own
    /// classifier runs it. /exit and /quit stay the only local commands.
    #[test]
    fn tui_forwards_compact_line_verbatim() {
        for line in [
            "/compact",
            "/compact keep the API decisions",
            "/compactx",
            "hello /compact world",
            "/model opus",
        ] {
            assert!(!intercepted_by_tui(line), "the TUI must forward {line:?}");
        }
        for line in ["/exit", "/quit", "  /exit  "] {
            assert!(intercepted_by_tui(line), "the TUI must intercept {line:?}");
        }
    }
}
