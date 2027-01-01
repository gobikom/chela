# Headless runs

## Worker result (`--result`)

When given `--result <path>`, a one-shot run writes a `WorkerResult` JSON file
(schema 1) atomically at exit — on success, error, and startup-failure paths (except
hooks fingerprint refusals, which exit 10 without a result), and when
`--continue <id> --result` refuses to continue (`exit_reason` is the stream `error` code:
`session-select-failed`, `head-check-failed` or `goal-load-failed`).
A parent process reads `$?` first, then the file:

```bash
chela -p "implement step 3" --result r.json > log.ndjson
echo "exit=$?"
jq .status r.json   # completed | failed | stopped | context_exhausted | error
```

The file is the contract: `$?` is authoritative, and a missing file with
`$? != 0` is itself the signal. The same JSON is persisted on the SQLite
task row when a session store is open (`persisted` field reports whether
that succeeded).

### Exit-code contract

| Code | Status | Exit reason |
|------|--------|-------------|
| 0 | completed / stopped | done / assistant_stopped |
| 1 | failed / error | done_failure / turn_failed |
| 2 | error | policy_capability_denied |
| 3 | error | provider_auth / startup |
| 4 | context_exhausted | context_exhausted |
| 10 | — | internal error (write failure / validation; framed `--session-dir` session or plain `--interactive`: fail-closed — see `process_end.reason`) |
| 11 | completed | done (the run finished, but its delegation reply was not delivered: `reply-undelivered`; plain `-p` only, see the [mailbox section](mailbox.md#ping-reply-mailbox)) |
| 101 | — | panic (no result file; documented gap) |

A startup failure (for example a missing `--cwd`, exit 10) in text mode prints
`❌ startup failed (exit code N): [code] message` on stderr. In stream-json the same cause is
an `error` event (followed by `turn_end`) on stdout, and no `❌` line is printed (chela#626).

One-shot runs ended by a signal (SIGTERM, SIGINT, SIGHUP, SIGQUIT) exit by that signal (shell code
`128 + signal`). With `--output-format stream-json` they write one `process_end` event as the last
event, with `exit_code: 128 + signal` and `reason: "signal"`, unless the signal comes
before the event stream is open, or the stream already has a partly written line or a `process_end` (a signal after a normal `process_end` leaves that one as it is).
`usage` and `total_cost_usd` cover the calls finished so far; `tasks_completed` is 0. The exit waits
at most 200 ms for the event, so a reader that does not read does not hold the exit; the event can
then be missing or cut.

A trusted-root problem at startup uses the code `trusted_path` and exits 10, for example a
`--trusted-path` that does not resolve or a default root that cannot be created, or, for a
subagent, one that is no longer in canonical form, a default root that differs from the parent's,
or a missing or mismatched `CHELA_SUBAGENT_ROOT_IDS`. `CHELA_SUBAGENT`,
`CHELA_SUBAGENT_TASK_STATE_ROOT`, `CHELA_SUBAGENT_ROOT_IDS`, `CHELA_SUBAGENT_PING_REPLY_ROOT` and
`CHELA_PARENT_SESSION_ID` are render-owned: the kernel sets them when it launches a subagent, and a
caller does not. Setting `CHELA_SUBAGENT` by hand makes chela start as a subagent, which needs the
other rendered keys; without them it refuses to start, before any tool or model call, with
`[trusted_path] subagent started without CHELA_SUBAGENT_TASK_STATE_ROOT: launch it through the
agent tool` and exit 10. With no credential at all, such a start fails earlier with exit 3
(`provider_auth`). Unset it to run chela normally.
