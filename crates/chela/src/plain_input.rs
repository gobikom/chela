//! chela#836: the plain `--interactive` stdin reader thread. It owns fd 0
//! (single-reader invariant, AC-8): lines arrive on an mpsc channel in input
//! order, and an exact trimmed `STOP`/`/stop` acts like a first Ctrl-C at
//! read time — cancelling the running turn (the kernel checks the token at
//! every step boundary, so the turn ends within one step) or hinting when
//! idle — without reaching the model or counting toward the 2-SIGINT window.

use std::io::{BufRead as _, Write as _};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;

use chela_kernel::interrupt::CancellationToken;

use crate::interactive_signals::{cancel_running_turn_or_hint, elog};

/// Maps onto the REPL loop's old `read_line` outcomes: `Line` was `Ok(n>0)`,
/// `Eof` was `Ok(0)`, `Err` was `Err(e)`.
pub(crate) enum PlainInput {
    Line(String),
    Eof,
    Err(std::io::Error),
}

/// Only an exact trimmed `STOP` or `/stop` counts (AC-6); case-insensitive
/// matching needs PSak's OK first (plan).
fn is_stop_word(trimmed: &str) -> bool {
    trimmed == "STOP" || trimmed == "/stop"
}

/// Spawn the detached reader thread (never joined; exit works as today).
pub(crate) fn spawn_plain_input_thread(
    token: CancellationToken,
    turn_running: Arc<AtomicBool>,
) -> Result<Receiver<PlainInput>, String> {
    let (sender, receiver) = mpsc::channel();
    std::thread::Builder::new()
        .name("chela-stdin".to_string())
        .spawn(move || {
            let stdin = std::io::stdin();
            let mut line = String::new();
            loop {
                line.clear();
                match stdin.lock().read_line(&mut line) {
                    Ok(0) => {
                        let _ = sender.send(PlainInput::Eof);
                        return;
                    }
                    Ok(_) => {
                        if is_stop_word(line.trim()) {
                            // The note only fires on a real cancel; an idle
                            // STOP shows the same hint an idle Ctrl-C does.
                            if cancel_running_turn_or_hint(&token, &turn_running) {
                                elog!("chela: STOP received — cancelling turn");
                            }
                            continue;
                        }
                        if sender.send(PlainInput::Line(line.clone())).is_err() {
                            return; // REPL loop is gone; nothing left to feed
                        }
                    }
                    Err(error) => {
                        let _ = sender.send(PlainInput::Err(error));
                        return;
                    }
                }
            }
        })
        .map_err(|error| format!("spawn stdin reader thread: {error}"))?;
    Ok(receiver)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_trimmed_stop_or_slash_stop_counts() {
        for (word, stop) in [
            ("STOP", true),
            ("/stop", true),
            ("  STOP  ", true),
            ("\t/stop\n", true),
            ("stop", false),
            ("Stop", false),
            ("please stop the server", false),
            ("STOP NOW", false),
            ("/stopnow", false),
            ("", false),
        ] {
            assert_eq!(is_stop_word(word.trim()), stop, "{word:?}");
        }
    }
}
