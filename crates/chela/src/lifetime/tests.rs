use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

struct Probe(AtomicBool);
impl StopProbe for Probe {
    fn probe(&self, observe: &mut dyn FnMut()) {
        if self.0.load(Ordering::Relaxed) {
            observe();
        }
    }
}

#[test]
fn l29_stable_reason_and_precommit_detail() {
    let l = life();
    l.latch(Terminal::USAGE);
    let other = l.clone();
    let (e, log) = logged(&l, move |bytes| {
        assert!(other.publication.get().is_none());
        let wire: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        assert_eq!(wire["reason"], "usage");
        assert!(wire.get("detail").is_none());
        Ok(())
    });
    let code = Terminal::USAGE;
    assert_eq!(
        l.finish(
            &e,
            code,
            (None, end(), Some("first\nsecond\x1b")),
            false,
            |_| Ok(()),
            |_, _| {}
        ),
        Reply::Committed {
            code,
            pending: None
        }
    );
    let wire: serde_json::Value =
        serde_json::from_slice(&std::fs::read(log.path()).unwrap()).unwrap();
    assert_eq!(wire["reason"], "usage");
    assert!(wire.get("detail").is_none());
    assert_eq!(
        l.publication.get(),
        Some(&(EndReason::Usage, Some("first second".into())))
    );
}

#[test]
fn l29_pair_is_available_to_another_thread_before_commit() {
    let life = life();
    let publication = life.publication.clone();
    let observed = Arc::new(AtomicBool::new(false));
    let observed_at_commit = observed.clone();
    life.outcome.before_commit(move || {
        thread::scope(|s| {
            s.spawn(|| {
                assert_eq!(
                    publication.get(),
                    Some(&(EndReason::TaskFinished, Some("detail".into())))
                );
                observed_at_commit.store(true, Ordering::Relaxed);
            })
            .join()
            .unwrap();
        });
    });
    let (emitter, _) = emitter(&life, |_| Ok(()));
    let reply = life.finish(
        &emitter,
        Terminal::DONE,
        (None, end(), Some("detail")),
        false,
        |_| Ok(()),
        |_, _| {},
    );
    assert!(observed.load(Ordering::Relaxed));
    assert_eq!(
        reply,
        Reply::Committed {
            code: Terminal::DONE,
            pending: None
        }
    );
}

#[test]
fn l30_stop_probe_respects_target() {
    struct TargetProbe(&'static str, &'static str);
    impl StopProbe for TargetProbe {
        fn probe(&self, observe: &mut dyn FnMut()) {
            if self.0 == self.1 {
                observe();
            }
        }
    }
    for (target, expected) in [("current", Some(Terminal::STOP)), ("other", None)] {
        let life = Lifetime::new(
            Instant::now() + Duration::from_secs(60),
            Arc::new(TargetProbe("current", target)),
        );
        assert_eq!(life.checkpoint(), expected);
        assert_eq!(life.token.is_cancelled(), expected.is_some());
    }
}

#[test]
fn arm_refuses_missing_stop_home() {
    const CHILD: &str = "CHELA_TEST_MISSING_STOP_HOME";
    if std::env::var_os(CHILD).is_some() {
        let err = Lifetime::arm(Instant::now(), Duration::from_secs(60), None)
            .err()
            .expect("arm accepted an unresolvable STOP home");
        assert!(err.to_string().contains("neither CHELA_HOME nor HOME"));
        return;
    }
    assert!(std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "lifetime::tests::arm_refuses_missing_stop_home"])
        .env(CHILD, "1")
        .env_remove("HOME")
        .env_remove("CHELA_HOME")
        .status()
        .unwrap()
        .success());
}

fn life() -> Lifetime {
    Lifetime::new(
        Instant::now() + Duration::from_secs(60),
        Arc::new(Probe(AtomicBool::new(false))),
    )
}

struct Spy(Lifetime, Mutex<Vec<DeliveryFailure>>);
impl FailureRecorder for Spy {
    fn record(&self, kind: DeliveryFailure) {
        self.0.record(kind);
        self.1.lock().unwrap().push(kind);
    }
}

type Flush = dyn FnMut(&[u8]) -> io::Result<()> + Send;
struct Sink {
    bytes: Vec<u8>,
    flush: Box<Flush>,
}
impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.bytes.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        (self.flush)(&self.bytes)
    }
}

fn emitter(
    l: &Lifetime,
    flush: impl FnMut(&[u8]) -> io::Result<()> + Send + 'static,
) -> (StreamEmitter, Arc<Spy>) {
    let spy = Arc::new(Spy(l.clone(), Mutex::default()));
    (
        StreamEmitter::new(
            Box::new(Sink {
                bytes: vec![],
                flush: Box::new(flush),
            }),
            "test",
        )
        .with_strict_delivery(spy.clone())
        .unwrap(),
        spy,
    )
}

fn end() -> Event {
    Event::ProcessEnd {
        tasks_completed: 0,
        total_cost_usd: None,
        duration_secs: 0.0,
        exit_code: -1,
        reason: None,
        usage: None,
    }
}

fn finish(l: &Lifetime, e: &StreamEmitter) -> Reply {
    l.finish(
        e,
        Terminal::DONE,
        (None, end(), None),
        false,
        |_| Ok(()),
        |_, _| {},
    )
}

/// B65 S7 (#1312): a detail holding a credential shape and a newline is masked and one line.
#[test]
fn process_end_detail_scrubs_a_credential_and_stays_one_line() {
    let l = life();
    let (e, log) = logged(&l, |_| Ok(()));
    let token = format!("ghp_{}", "K".repeat(36));
    let detail = format!("failed with {token}\nsecond");
    assert_eq!(
        l.finish(
            &e,
            Terminal::DONE,
            (None, end(), Some(&detail)),
            true,
            |_| Ok(()),
            |_, _| {}
        ),
        Reply::Committed {
            code: Terminal::DONE,
            pending: None
        }
    );
    let published = l.publication.get().cloned().unwrap();
    let shown = published.1.unwrap();
    assert!(!shown.contains(&token), "{shown:?}");
    assert!(!shown.contains('\n'), "{shown:?}");
    assert!(shown.contains("[REDACTED:github-token]"), "{shown:?}");
    let wire = std::fs::read_to_string(log.path()).unwrap();
    assert!(!wire.contains(&token), "{wire}");
}

#[test]
fn i1_write_failure_and_stop_first_wins() {
    for stop_first in [false, true] {
        let l = life();
        let (e, spy) = emitter(&l, |bytes| {
            if bytes.starts_with(b"{") && !String::from_utf8_lossy(bytes).contains("process_end") {
                Err(io::Error::other("flush"))
            } else {
                Ok(())
            }
        });
        if stop_first {
            assert_eq!(l.observe(Op::Observe(Terminal::STOP)), Reply::Ok);
        }
        assert!(e.emit(&Event::TurnStart { turn: 1 }).is_err());
        assert_eq!(*spy.1.lock().unwrap(), [DeliveryFailure::Flush]);
        let _ = l.observe(Op::Observe(Terminal::STOP));
        let code = if stop_first {
            Terminal::STOP
        } else {
            Terminal::DELIVERY_FAILED
        };
        assert_eq!(
            finish(&l, &e),
            Reply::Committed {
                code,
                pending: None
            }
        );
    }
}

/// P2/P4, A6.17(b): I2 produces {(8, tee), (10, tee)} and records before diagnosis.
#[test]
fn i2_teardown_records_failure_before_diagnostic() {
    use Terminal as T;
    for stop_first in [true, false] {
        let l = life();
        let code = if stop_first {
            T::STOP
        } else {
            T::DELIVERY_FAILED
        };
        let (e, log) = logged(&l, move |bytes| {
            assert_wire_code(bytes, code.code());
            Ok(())
        });
        let stop = || l.observe(Op::Observe(T::STOP));
        let check_stop =
            |reply| thread::scope(|s| assert_eq!(s.spawn(stop).join().unwrap(), reply));
        let diagnosed = AtomicBool::new(false);
        assert_eq!(
            l.finish(
                &e,
                T::DONE,
                (None, end(), None),
                false,
                |_| {
                    if stop_first {
                        check_stop(Reply::Ok);
                        panic!("cleanup panic");
                    }
                    Err(io::Error::other("cleanup"))
                },
                |kind, _| {
                    assert_eq!(kind, "teardown-failed");
                    assert_eq!(l.outcome.latched(), Some(code));
                    assert!(l.token.is_cancelled());
                    check_stop(Reply::Lost(code));
                    assert_eq!(log.as_file().metadata().unwrap().len(), 0);
                    diagnosed.store(true, Ordering::Relaxed);
                }
            ),
            Reply::Committed {
                code,
                pending: None
            }
        );
        assert!(diagnosed.load(Ordering::Relaxed));
        assert_wire_code(&std::fs::read(log.path()).unwrap(), code.code());
    }
}

#[test]
fn terminal_sink_panic_resolves_as_write_failed() {
    let l = life();
    let (e, log) = logged(&l, |_| panic!("sink panic"));
    assert_eq!(finish(&l, &e), Reply::Final(Terminal::WRITE_FAILED));
    assert_eq!(log.as_file().metadata().unwrap().len(), 0);
}

/// A6.32 boundary 3 (P-FINALIZE-NO-PANIC): a diagnostic that panics, as `eprintln!` does on a
/// closed stderr, cannot replace the resolved code after a teardown or terminal failure. M3:
/// the teardown error carries the panic payload.
#[test]
fn panicking_diagnostic_keeps_the_resolved_code() {
    for (teardown_panics, sink_fails, expected) in [
        (
            true,
            false,
            Reply::Committed {
                code: Terminal::DELIVERY_FAILED,
                pending: None,
            },
        ),
        (false, true, Reply::Final(Terminal::WRITE_FAILED)),
    ] {
        let l = life();
        let (e, _log) = logged(&l, move |_| {
            if sink_fails {
                Err(io::Error::other("closed"))
            } else {
                Ok(())
            }
        });
        let seen = Mutex::new(Vec::new());
        let reply = l.finish(
            &e,
            Terminal::DONE,
            (None, end(), None),
            false,
            |_| {
                if teardown_panics {
                    panic!("drop panic");
                }
                Ok(())
            },
            |kind, error| {
                seen.lock().unwrap().push(format!("{kind}: {error}"));
                panic!("failed printing to stderr");
            },
        );
        assert_eq!(reply, expected);
        let seen = seen.into_inner().unwrap();
        let want = if teardown_panics {
            "teardown-failed: panic during teardown: drop panic"
        } else {
            "terminal-write-failed: closed"
        };
        assert_eq!(seen, [want]);
    }
}

/// A6.32 boundaries 1 and 3 at process level: a child whose stderr is a pipe with no reader
/// runs real text-mode finishes with the real `diagnose_one_shot`. Boundary 1: the terminal
/// line fails as terminal_write_failed. Boundary 3: an injected teardown Err plus the broken
/// stderr still exits through `published_exit` with 10, never a panic's 101.
#[cfg(unix)]
#[test]
fn closed_stderr_finish_exits_with_the_published_code() {
    use std::process::{Command, Stdio};
    const CHILD: &str = "CHELA_TEST_CLOSED_STDERR_FINISH";
    if std::env::var_os(CHILD).is_some() {
        // The parent drops the stderr reader, then releases this read with stdin EOF.
        let _ = io::Read::read_to_end(&mut io::stdin(), &mut Vec::new());
        let text_finish = |teardown: io::Result<()>| {
            let l = life();
            let (e, _log) = logged(&l, |_| Ok(()));
            let (events, diagnose) = ((None, end(), None), crate::diagnose_one_shot);
            l.finish(&e, Terminal::DONE, events, true, |_| teardown, diagnose)
        };
        assert_eq!(text_finish(Ok(())), Reply::Final(Terminal::WRITE_FAILED));
        let reply = text_finish(Err(io::Error::other("injected teardown")));
        assert_eq!(reply, Reply::Final(Terminal::DELIVERY_FAILED));
        std::process::exit(crate::published_exit(reply).code());
    }
    let mut child = Command::new(std::env::current_exe().unwrap())
        // --nocapture: print macros reach the real (broken) fd 2, not libtest's buffer.
        .args([
            "--nocapture",
            "--exact",
            "lifetime::tests::closed_stderr_finish_exits_with_the_published_code",
        ])
        .env(CHILD, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stderr.take());
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(10), "child stdout:\n{stdout}");
}

fn force(l: &Lifetime, expected: Terminal) {
    thread::scope(|s| {
        s.spawn(|| assert_eq!(l.outcome.apply(Op::Force), Reply::Forced(expected)))
            .join()
            .unwrap();
    });
}

/// P1/P3/P5/P6: I3 covers {(0, tee), (9, no tee), (9, tee)}.
/// A6.17(a,c,d): Force in flush→Commit rejects tee; late Observe reads the forced code.
#[test]
fn i3_force_vs_commit_and_late_observe() {
    use Terminal as T;
    for (wall_first, force_in_flush, pending, expected, tee) in [
        (false, false, false, T::DONE, true),
        (true, false, false, T::WALL, true),
        (false, true, false, T::WALL, false),
        (false, true, true, T::STOP, false),
    ] {
        let l = life();
        if wall_first {
            assert_eq!(l.observe(Op::Observe(T::WALL)), Reply::Ok);
        }
        let other = l.clone();
        let (e, log) = logged(&l, move |bytes| {
            assert_wire_code(bytes, if wall_first { 9 } else { 0 });
            if pending {
                assert_eq!(other.observe(Op::Observe(T::STOP)), Reply::Ok);
            }
            if force_in_flush {
                force(&other, expected);
                assert_eq!(other.observe(Op::Observe(T::BUDGET)), Reply::Lost(expected));
                assert_eq!(finish(&other, &e_unused()), Reply::Forced(expected));
            }
            Ok(())
        });
        let result = finish(&l, &e);
        if tee {
            assert_eq!(
                result,
                Reply::Committed {
                    code: expected,
                    pending: None
                }
            );
            assert_wire_code(&std::fs::read(log.path()).unwrap(), expected.code());
            force(&l, expected);
        } else {
            assert_eq!(result, Reply::Forced(expected));
            assert_eq!(log.as_file().metadata().unwrap().len(), 0);
        }
    }
}

fn e_unused() -> StreamEmitter {
    StreamEmitter::new(Box::new(io::sink()), "duplicate")
}

fn assert_wire_code(bytes: &[u8], code: u16) {
    let event: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    assert_eq!(event["exit_code"], code);
}

fn logged(
    l: &Lifetime,
    flush: impl FnMut(&[u8]) -> io::Result<()> + Send + 'static,
) -> (StreamEmitter, tempfile::NamedTempFile) {
    let log = tempfile::NamedTempFile::new().unwrap();
    let e = StreamEmitter::strict_with_log(
        Box::new(Sink {
            bytes: vec![],
            flush: Box::new(flush),
        }),
        log.reopen().unwrap(),
        "test",
        Arc::new(Spy(l.clone(), Mutex::default())),
    );
    (e, log)
}

/// P7 / A6.12: a concurrent duplicate cannot steal ownership; sealed writes cannot Observe.
#[test]
fn i4_duplicate_and_post_seal_producer_do_not_change_outcome() {
    let l = life();
    let (e, spy) = emitter(&l, |_| Ok(()));
    assert_eq!(
        l.finish(
            &e,
            Terminal::DONE,
            (None, end(), None),
            false,
            |_| {
                let before = l.outcome.word();
                thread::scope(|s| {
                    s.spawn(|| {
                        assert_eq!(finish(&l, &e), Reply::InProgress);
                        assert!(e.emit(&Event::TurnStart { turn: 1 }).is_err());
                    })
                    .join()
                    .unwrap();
                });
                assert_eq!(l.outcome.word(), before);
                Ok(())
            },
            |_, _| {}
        ),
        Reply::Committed {
            code: Terminal::DONE,
            pending: None
        }
    );
    assert_eq!(finish(&l, &e), Reply::Final(Terminal::DONE));
    assert!(spy.1.lock().unwrap().is_empty());
}

/// P2 / I10 (#1161 R1 code C1): a terminal flush fails without teeing success.
/// P5/P7 / I5b: Force sees pending STOP before Fail or the resolution during diagnostics.
#[test]
fn i5_i7_i10_terminal_failure_resolves_before_diagnostic() {
    use Terminal as T;
    for (latched, pending, force_before, code) in [
        (None, false, false, T::WRITE_FAILED),
        (Some(T::BUDGET), false, false, T::BUDGET),
        (Some(T::STOP), false, false, T::STOP),
        (None, true, false, T::STOP),
        (None, true, true, T::STOP),
    ] {
        let l = life();
        if let Some(event) = latched {
            assert_eq!(l.observe(Op::Observe(event)), Reply::Ok);
        }
        let other = l.clone();
        let (e, log) = logged(&l, move |bytes| {
            assert_wire_code(bytes, latched.unwrap_or(T::DONE).code());
            assert_eq!(finish(&other, &e_unused()), Reply::InProgress);
            if pending {
                assert_eq!(other.observe(Op::Observe(T::STOP)), Reply::Ok);
            }
            if force_before {
                force(&other, code);
            }
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "flush failed"))
        });
        let expected = if force_before {
            Reply::Forced(code)
        } else {
            Reply::Final(code)
        };
        assert_eq!(
            l.finish(
                &e,
                T::DONE,
                (None, end(), None),
                false,
                |_| Ok(()),
                |kind, _| {
                    assert_eq!(kind, "terminal-write-failed");
                    assert_eq!(finish(&l, &e_unused()), expected);
                    assert_eq!(log.as_file().metadata().unwrap().len(), 0);
                    force(&l, code);
                }
            ),
            expected
        );
    }
}

/// I6: pending STOP is reported but clean publication wins; STOP before Admit wins.
#[test]
fn i6_pending_stop_is_returned_on_commit() {
    use Terminal as T;
    for stop_before in [true, false] {
        let l = life();
        if stop_before {
            assert_eq!(l.observe(Op::Observe(T::STOP)), Reply::Ok);
        }
        let code = if stop_before { T::STOP } else { T::DONE };
        let other = l.clone();
        let (e, log) = logged(&l, move |bytes| {
            assert_wire_code(bytes, code.code());
            if !stop_before {
                assert_eq!(other.observe(Op::Observe(T::STOP)), Reply::Ok);
            }
            Ok(())
        });
        assert_eq!(
            finish(&l, &e),
            Reply::Committed {
                code,
                pending: (!stop_before).then_some(T::STOP)
            }
        );
        assert_wire_code(&std::fs::read(log.path()).unwrap(), code.code());
        force(&l, code);
    }
}

/// I9 / I10 (#1161 R1 sfh C2): Force during teardown prevents publication.
#[test]
fn i9_force_before_admit_and_during_nonzero_publication() {
    use Terminal as T;
    for (event, during_flush, code) in [
        (None, false, T::WALL),
        (Some(T::DELIVERY_FAILED), false, T::DELIVERY_FAILED),
        (Some(T::STOP), true, T::STOP),
    ] {
        let l = life();
        if let Some(event) = event {
            assert_eq!(l.observe(Op::Observe(event)), Reply::Ok);
        }
        let other = l.clone();
        let (e, log) = logged(&l, move |bytes| {
            assert!(during_flush, "forced teardown cannot publish");
            assert_wire_code(bytes, code.code());
            force(&other, code);
            Ok(())
        });
        assert_eq!(
            l.finish(
                &e,
                T::DONE,
                (None, end(), None),
                false,
                |_| {
                    if !during_flush {
                        force(&l, code);
                    }
                    Ok(())
                },
                |_, _| panic!("unexpected diagnostic")
            ),
            Reply::Forced(code)
        );
        assert_eq!(log.as_file().metadata().unwrap().len(), 0);
    }
}

#[test]
fn i8_l16_checkpoint_priority_and_prior_wall() {
    use Terminal as T;
    for wall_first in [false, true] {
        let probe = Arc::new(Probe(AtomicBool::new(!wall_first)));
        let l = Lifetime::new(Instant::now(), probe.clone());
        if wall_first {
            assert_eq!(l.checkpoint(), Some(T::WALL));
            probe.0.store(true, Ordering::Relaxed);
        }
        let code = if wall_first { T::WALL } else { T::STOP };
        assert_eq!(l.checkpoint(), Some(code));
        probe.0.store(false, Ordering::Relaxed);
        assert_eq!(l.checkpoint(), Some(code));
        let (e, log) = logged(&l, move |bytes| {
            assert_wire_code(bytes, code.code());
            Ok(())
        });
        assert_eq!(
            finish(&l, &e),
            Reply::Committed {
                code,
                pending: None
            }
        );
        assert_wire_code(&std::fs::read(log.path()).unwrap(), code.code());
    }
}

#[cfg(unix)]
#[test]
fn l23b_published_while_tee_cannot_write() {
    use std::os::{fd::OwnedFd, unix::net::UnixStream};
    let (mut writer, reader) = UnixStream::pair().unwrap();
    writer.set_nonblocking(true).unwrap();
    loop {
        match writer.write(&[0; 4096]) {
            Ok(n) => assert_ne!(n, 0),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("fill tee: {e}"),
        }
    }
    writer.set_nonblocking(false).unwrap();
    let l = life();
    let (flushed, bytes) = mpsc::sync_channel(1);
    let e = StreamEmitter::strict_with_log(
        Box::new(Sink {
            bytes: vec![],
            flush: Box::new(move |out| {
                assert_wire_code(out, 0);
                flushed.send(()).unwrap();
                Ok(())
            }),
        }),
        std::fs::File::from(OwnedFd::from(writer)),
        "test",
        Arc::new(l.clone()),
    );
    thread::scope(|s| {
        let mut reader = Some(reader);
        let (done, reply) = mpsc::channel();
        let owner = l.clone();
        s.spawn(move || done.send(finish(&owner, &e)).unwrap());
        // The reader drops before the scoped thread is joined, including on failure.
        let reader = reader.take().unwrap();
        bytes.recv_timeout(Duration::from_secs(5)).unwrap();
        let limit = Instant::now() + Duration::from_secs(5);
        let duplicate = e_unused();
        loop {
            match finish(&l, &duplicate) {
                Reply::Final(Terminal::DONE) => break,
                Reply::InProgress if Instant::now() < limit => thread::yield_now(),
                other => panic!("tee must not hold up publication: {other:?}"),
            }
        }
        assert!(matches!(reply.try_recv(), Err(mpsc::TryRecvError::Empty)));
        force(&l, Terminal::DONE);
        drop(reader);
        assert_eq!(
            reply.recv_timeout(Duration::from_secs(5)).unwrap(),
            Reply::Committed {
                code: Terminal::DONE,
                pending: None,
            }
        );
    });
}

/// I11: fatal auth or STOP wins first; Force may beat both or land before/after Commit.
#[test]
fn i11_fatal_stop_and_force() {
    use Terminal as T;
    let fatal = T::fatal(chela_transport::ExitCode::ProviderAuth, 17).unwrap();
    for [first, second] in [[fatal, T::STOP], [T::STOP, fatal]] {
        for phase in 0..4 {
            let l = life();
            if phase == 0 {
                force(&l, T::WALL);
            }
            assert_eq!(
                l.observe(Op::Observe(first)),
                if phase == 0 {
                    Reply::Lost(T::WALL)
                } else {
                    Reply::Ok
                }
            );
            if phase == 1 {
                force(&l, first);
            }
            thread::scope(|s| {
                assert_eq!(
                    s.spawn(|| l.observe(Op::Observe(second))).join().unwrap(),
                    Reply::Lost(if phase == 0 { T::WALL } else { first })
                );
            });
            let other = l.clone();
            let (e, log) = logged(&l, move |bytes| {
                assert!(phase >= 2, "forced owner must not write");
                assert_wire_code(bytes, first.code());
                if phase == 2 {
                    force(&other, first);
                }
                Ok(())
            });
            let expected = match phase {
                0 => Reply::Forced(T::WALL),
                1 | 2 => Reply::Forced(first),
                _ => Reply::Committed {
                    code: first,
                    pending: None,
                },
            };
            assert_eq!(finish(&l, &e), expected);
            if phase == 3 {
                assert_wire_code(&std::fs::read(log.path()).unwrap(), first.code());
                force(&l, first);
            } else {
                assert_eq!(log.as_file().metadata().unwrap().len(), 0);
            }
        }
    }
}

/// A6.33 boundary 2 (P-ONE-SHOT-PANIC-BOUNDARY): a body that panics before Claim latches
/// INTERNAL, and `finish` runs exactly once with the panic text as its detail. A body that
/// returns never reaches `finish`.
#[test]
fn panic_boundary_publishes_internal_with_the_panic_text() {
    let l = life();
    let (e, _) = emitter(&l, |_| Ok(()));
    let calls = std::cell::Cell::new(0);
    let reply = Lifetime::panic_boundary(
        || Some((&l, ())),
        || -> Reply { std::panic::panic_any(String::from("boom")) },
        |_, (), terminal, detail| {
            calls.set(calls.get() + 1);
            assert_eq!(l.outcome.latched(), Some(Terminal::INTERNAL));
            assert_eq!(detail, "panic during one-shot: boom");
            let events = (None, end(), Some(detail));
            l.finish(&e, terminal, events, false, |_| Ok(()), |_, _| {})
        },
    );
    assert_eq!(calls.get(), 1);
    let code = Terminal::INTERNAL;
    assert_eq!(
        reply,
        Reply::Committed {
            code,
            pending: None
        }
    );
    let detail = Some("panic during one-shot: boom".to_owned());
    assert_eq!(l.publication.get(), Some(&(EndReason::TaskError, detail)));
    let clean = life();
    let armed = || Some((&clean, ()));
    let value = Lifetime::panic_boundary(armed, || 7, |_, (), _, _| unreachable!("clean body"));
    assert_eq!((value, clean.outcome.latched()), (7, None));
}

/// A6.34: with nothing armed, the boundary resumes the original panic payload unchanged
/// (the pre-arm exit path, A6.27) and never runs `finish`.
#[test]
fn panic_boundary_before_arm_resumes_the_original_panic() {
    let caught = std::panic::catch_unwind(|| {
        Lifetime::panic_boundary(
            || None::<(&Lifetime, ())>,
            || -> u8 { std::panic::panic_any(String::from("pre-arm")) },
            |_, (), _, _| unreachable!("finish before arm"),
        )
    });
    let payload = caught.expect_err("the panic resumes");
    assert_eq!(
        payload.downcast_ref::<String>().map(String::as_str),
        Some("pre-arm")
    );
}

/// A6.33 boundary 4 at process level: in a child whose stderr is a pipe with no reader, a
/// real strict TextRenderer's spinner thread panics (its poisoned-mutex warning is an
/// `eprintln!`). The armed body then panics, and its unwind drops the renderer. Drop's
/// stop_spinner must not panic again (that aborts: SIGABRT). The boundary's real text-mode
/// finish runs with the real `diagnose_one_shot`, and the child exits the resolved code.
#[cfg(unix)]
#[test]
fn spinner_panic_dropped_during_unwind_exits_with_the_resolved_code() {
    use std::process::{Command, Stdio};
    const CHILD: &str = "CHELA_TEST_SPINNER_UNWIND";
    static SPINNER_PANICKED: AtomicBool = AtomicBool::new(false);
    if std::env::var_os(CHILD).is_some() {
        let _ = io::Read::read_to_end(&mut io::stdin(), &mut Vec::new());
        std::panic::set_hook(Box::new(|info| {
            if info
                .payload_as_str()
                .is_some_and(|p| p.contains("printing to stderr"))
            {
                SPINNER_PANICKED.store(true, Ordering::Relaxed);
            }
        }));
        let pending = Arc::new(Mutex::new(None::<String>));
        let poison = pending.clone();
        let _ = thread::spawn(move || {
            let _held = poison.lock();
            panic!("poison the pending-tool mutex")
        })
        .join();
        let l = life();
        let recorder: Arc<dyn FailureRecorder> = Arc::new(l.clone());
        let mut renderer =
            chela_transport::text::TextRenderer::new().with_strict_delivery(recorder);
        renderer.set_pending_tool_handle(pending);
        renderer.render_turn_start(1);
        let waited = Instant::now();
        while !SPINNER_PANICKED.load(Ordering::Relaxed) {
            assert!(
                waited.elapsed() < Duration::from_secs(30),
                "spinner never panicked"
            );
            thread::sleep(POLL);
        }
        let (e, _log) = logged(&l, |_| Ok(()));
        let reply = Lifetime::panic_boundary(
            || Some((&l, ())),
            move || -> Reply {
                let _renderer = renderer;
                panic!("armed body")
            },
            |_, (), terminal, detail| {
                // The dropped spinner's join failure was recorded before the boundary latch.
                assert_eq!(l.outcome.latched(), Some(Terminal::DELIVERY_FAILED));
                let events = (None, end(), Some(detail));
                l.finish(
                    &e,
                    terminal,
                    events,
                    true,
                    |_| Ok(()),
                    crate::diagnose_one_shot,
                )
            },
        );
        assert_eq!(reply, Reply::Final(Terminal::DELIVERY_FAILED));
        std::process::exit(crate::published_exit(reply).code());
    }
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--nocapture",
            "--exact",
            "lifetime::tests::spinner_panic_dropped_during_unwind_exits_with_the_resolved_code",
        ])
        .env(CHILD, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stderr.take());
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(10), "child stdout:\n{stdout}");
}
