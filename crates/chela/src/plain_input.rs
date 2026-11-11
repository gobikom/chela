//! chela#836: the plain `--interactive` stdin reader thread. It owns fd 0
//! (single-reader invariant, AC-8): lines arrive on an mpsc channel in input
//! order, and an exact trimmed `STOP`/`/stop` acts like a first Ctrl-C at
//! read time — cancelling the running turn or hinting when idle — without
//! reaching the model or counting toward the 2-SIGINT window.
//! chela#839: an exact `/steer <text>` line goes into the turn's
//! [`SteeringInbox`] instead; while idle it is sent on the channel as an
//! ordinary prompt. The stderr acks are tty-only, so a FIFO session is silent.

use std::io::{BufRead as _, Write as _};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;

use chela_kernel::interrupt::CancellationToken;
use chela_kernel::steering::SteeringInbox;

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

/// chela#839 (B11): only an exact trimmed `/steer` (empty text) or a
/// `/steer ` prefix counts — `/steering` and `/steerx` are ordinary lines.
fn steer_text(trimmed: &str) -> Option<String> {
    if trimmed == "/steer" {
        Some(String::new())
    } else {
        trimmed
            .strip_prefix("/steer ")
            .map(|rest| rest.trim().to_string())
    }
}

/// Spawn the detached reader thread (never joined; exit works as today).
/// `ack` gates the stderr acks (tty-only), never the dropped-steer warning.
pub(crate) fn spawn_plain_input_thread(
    token: CancellationToken,
    turn_running: Arc<AtomicBool>,
    steering: Arc<SteeringInbox>,
    ack: bool,
) -> Result<Receiver<PlainInput>, String> {
    let (sender, receiver) = mpsc::channel();
    std::thread::Builder::new()
        .name("chela-stdin".to_string())
        .spawn(move || {
            let stdin = std::io::stdin();
            let mut line = String::new();
            // chela#839 (B8): queued-line ack counter, reset on idle.
            let mut queued = 0usize;
            loop {
                line.clear();
                match stdin.lock().read_line(&mut line) {
                    Ok(0) => {
                        let _ = sender.send(PlainInput::Eof);
                        return;
                    }
                    Ok(_) => {
                        let trimmed = line.trim();
                        if is_stop_word(trimmed) {
                            // The note only fires on a real cancel; an idle
                            // STOP shows the same hint an idle Ctrl-C does.
                            if cancel_running_turn_or_hint(&token, &turn_running) {
                                elog!("chela: STOP received — cancelling turn");
                            }
                            continue;
                        }
                        if let Some(text) = steer_text(trimmed) {
                            if text.is_empty() {
                                if ack {
                                    elog!("chela: usage: /steer <text>");
                                } else {
                                    // chela#839 (review R1): a piped session has
                                    // no stderr — surface the bare /steer by
                                    // letting it flow through as an ordinary
                                    // prompt instead of dropping it silently.
                                    if sender.send(PlainInput::Line(trimmed.to_string())).is_err() {
                                        return;
                                    }
                                }
                            } else if let Ok(pending) = steering.offer(text.clone()) {
                                if ack {
                                    elog!("chela: steering: will apply at next step ({pending})");
                                }
                            } else {
                                // No turn running (B6): an ordinary prompt.
                                if ack {
                                    elog!("chela: no turn running; sent as a prompt");
                                }
                                if sender.send(PlainInput::Line(text)).is_err() {
                                    return;
                                }
                                queued = 0;
                            }
                            continue;
                        }
                        let running = turn_running.load(Ordering::SeqCst);
                        if running {
                            queued += 1;
                            if ack {
                                elog!("chela: queued ({queued})");
                            }
                        } else {
                            queued = 0;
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

    /// chela#839 AC-4 (B6, B7, B11): the /steer parse table next to the
    /// stop-word table — payload trimmed, prefix match only.
    #[test]
    fn steer_parse_table() {
        // (raw, Some(payload) when it is a /steer line)
        for (word, steer) in [
            ("/steer", Some(String::new())),
            ("  /steer  ", Some(String::new())),
            ("/steer fix X", Some("fix X".to_string())),
            ("  /steer   fix X  ", Some("fix X".to_string())),
            ("/steer ", Some(String::new())),
            ("/steering", None::<String>),
            ("/steerx", None),
            ("/steerx y", None),
            ("/steerextra", None),
            ("/stop", None),
            ("stop", None),
            ("", None),
        ] {
            assert_eq!(steer_text(word.trim()), steer, "{word:?}");
        }
    }
}
