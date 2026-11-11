//! chela#839: mid-turn steering for the plain `--interactive` REPL. The
//! stdin reader routes a `/steer <text>` here; the conversation loop drains
//! it at the loop top (the same injection point chela#750 notices land).
//! The open/closed switch and the push sit under ONE mutex, so a steer read
//! while the turn finishes is never lost — delivered, or returned by `close`.

use std::sync::{Mutex, PoisonError};

#[derive(Default)]
struct SteerState {
    open: bool,
    items: Vec<String>,
}

/// The turn-scoped steering mailbox, shared by reader and loop.
#[derive(Default)]
pub struct SteeringInbox {
    state: Mutex<SteerState>,
}

/// The prefix the injected message carries.
pub const STEERING_PREFIX: &str = "[The user is steering this turn]";

impl SteeringInbox {
    /// A lock that a panicked holder leaves usable (approval.rs's pattern).
    fn lock(&self) -> std::sync::MutexGuard<'_, SteerState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The REPL, right before a turn runs: steers start being accepted.
    pub fn open(&self) {
        self.lock().open = true;
    }

    /// The REPL, after the turn: refuse offers, return leftovers (B10).
    /// Ignoring the return silently drops steers — hence `must_use`.
    #[must_use]
    pub fn close(&self) -> Vec<String> {
        let mut state = self.lock();
        state.open = false;
        std::mem::take(&mut state.items)
    }

    /// The reader thread. `Ok(pending count)` when the turn accepts the
    /// steer; `Err(text)` gives the text back when no turn is running so
    /// the caller can send it as an ordinary prompt instead.
    pub fn offer(&self, text: String) -> Result<usize, String> {
        let mut state = self.lock();
        if state.open {
            state.items.push(text);
            Ok(state.items.len())
        } else {
            Err(text)
        }
    }

    /// The conversation loop, at its top-of-loop injection point.
    pub fn take(&self) -> Vec<String> {
        let mut state = self.lock();
        if state.open {
            std::mem::take(&mut state.items)
        } else {
            Vec::new()
        }
    }
}

/// One user message: prefix, then every steer in order, blank-separated.
#[must_use]
pub fn render(items: &[String]) -> Option<String> {
    if items.is_empty() {
        return None;
    }
    Some(format!("{STEERING_PREFIX}\n{}", items.join("\n\n")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn render_joins_in_order_and_prefixes_once() {
        assert_eq!(render(&[]), None);
        let one = render(&["fix X".to_string()]).expect("one");
        assert_eq!(one, "[The user is steering this turn]\nfix X");
        let two = render(&["a".to_string(), "b".to_string()]).expect("two");
        assert_eq!(
            two, "[The user is steering this turn]\na\n\nb",
            "two steers are ONE message in order"
        );
    }

    #[test]
    fn open_closed_semantics() {
        let inbox = SteeringInbox::default();
        assert!(inbox.offer("x".to_string()).is_err(), "closed at first");
        assert!(inbox.take().is_empty(), "nothing while closed");
        inbox.open();
        assert_eq!(inbox.offer("a".to_string()), Ok(1));
        assert_eq!(inbox.offer("b".to_string()), Ok(2), "pending count grows");
        assert_eq!(inbox.take(), vec!["a".to_string(), "b".to_string()]);
        assert!(inbox.take().is_empty(), "take drains");
        assert!(inbox.close().is_empty(), "drained close returns nothing");
        assert_eq!(
            inbox.offer("late".to_string()),
            Err("late".to_string()),
            "closed: the text comes back for the reader's prompt path"
        );
        assert!(
            inbox.take().is_empty(),
            "take never returns items after close"
        );
    }

    /// chela#839 AC-7 (B10): a steer read while the turn finishes is never
    /// lost — under one mutex it lands in `take`, in `close`'s leftover, or
    /// comes back as `Err` (the reader's prompt path). 1000 iterations.
    #[test]
    fn steer_racing_turn_end_is_never_lost() {
        for _ in 0..1000 {
            let inbox = Arc::new(SteeringInbox::default());
            inbox.open();
            let racer = Arc::clone(&inbox);
            let offers = std::thread::spawn(move || {
                let mut rejected = Vec::new();
                for i in 0..8 {
                    if let Err(text) = racer.offer(format!("{i}")) {
                        rejected.push(text);
                    }
                }
                rejected
            });
            let mut seen = inbox.take();
            seen.extend(inbox.close());
            seen.extend(offers.join().expect("racer"));
            seen.sort();
            let offered: Vec<String> = (0..8).map(|i| i.to_string()).collect();
            assert_eq!(seen, offered, "every offer lands in exactly one place");
        }
    }
}
