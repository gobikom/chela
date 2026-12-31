# Hooks

Configure hooks in the `hooks` object of the chela config. `PreToolUse` and
`PostToolUse` take a `tool` name (or `*`), optional `match` regex, a `command`
array, optional `timeout_secs` (default 5, bounded to 30) and optional
`fail_mode` (`closed` or `open`). A sub-agent must have the same hooks as the
session that started it: the session passes a fingerprint of its canonical
`hooks` value (ignoring object key order and empty lists of hook kinds). A
sub-agent checks it before validating the hooks. If the hooks in `config.json`
were added, removed or edited during the session, the sub-agent refuses to start
before any model call or tool; restart chela to use the new hooks. A plain
`chela -p` run has no such fingerprint. Tool hooks receive `CHELA_TOOL` and
`CHELA_EVENT`; `PreToolUse` receives the tool input on stdin and can deny on
nonzero exit, while `PostToolUse` receives `{input, output, is_error}` and is
advisory. No hook (tool or compaction) inherits provider API keys: the shared
`CREDENTIAL_ENV_KEYS` list (including `CLAUDE_CONFIG_HOME`) and every `ANTHROPIC_*`
variable are removed, as for `bash` (unlike `bash`, `CHELA_*` variables are kept).

On Linux and macOS, the time limit covers the hook and its pipe I/O. On timeout, chela
kills the hook's process group and closes its pipes without waiting for any
process that left the group. If the hook exits on its own, chela keeps its exit
code and the output it has read, waits up to 100 ms more for output, and leaves
any background child alone. Chela's exit sweep stops running hook groups; a
hook requested after the sweep starts still runs with its own time limit, but
is not part of that sweep. A plain chat's forced exit refuses to start new hooks, and a
refused PreToolUse hook does not approve the tool. Plain chat Ctrl-C, a framed interrupt, and the first
terminal signal in a framed session send SIGINT to a running hook. On a plain
chat's forced exit, the sweep can send SIGTERM instead. If the hook is still
running after a 100 ms grace, chela starts the same group kill as on timeout.
If the hook exits sooner, chela still drains output for up to 100 ms
and kills any children left in the group. An interrupted PreToolUse hook cannot
approve the tool, even if it exits zero or is configured to fail open. A hook runs
in its own process group, so it cannot read answers from the terminal
(`/dev/tty`): it would stop there until its time limit.

`PreCompact` hooks use `matcher: "manual" | "auto"` instead of `tool`/`match`;
omit `matcher` to run for both. The stdin JSON contains
`hook_event_name: "PreCompact"`, `trigger`, `session_id` (empty without a
store), `cwd`, `custom_instructions` (empty for auto) and `transcript_path`,
plus `ledger_digest` when that mode is `shadow` or `on` (see below).
`transcript_path` names a Claude-Code-shaped JSONL snapshot of the recent
conversation (the last 64 user/assistant messages, text blocks only — tool
calls and results are left out — at most 256 KiB), written mode 0600 under
`${CHELA_HOME}/compact-transcripts/` (a 0700 directory) for this attempt only:
the same file is passed to `PostCompact`, and it is removed when the attempt
ends, whatever the outcome; a file left by a killed process is swept after
24 hours. It is `""` when the session has no text yet or the file could not be
written — the latter is reported as a `compact_transcript_unavailable` notice
with the reason. The environment sets
`CHELA_EVENT=PreCompact` and `CHELA_TOOL=compact`. On a nonzero exit, the block
reason is the hook's first stderr line, or a fixed fallback string
(`"blocked by PreCompact hook (no reason given)"`) when stderr is empty —
stdout and the exit code itself are never read. The reason is then stripped of
control and bidi characters and capped at 512 characters before it reaches
stderr, the TUI, or any other consumer, the same treatment every other
off-process string gets before reaching a terminal.

| Trigger | Default on hook failure | Explicit `fail_mode` |
| --- | --- | --- |
| Manual | Block compaction | `open` proceeds; `closed` blocks |
| Auto | Warn and proceed | `closed` blocks; `open` proceeds |

When a hook exits nonzero but `fail_mode` (or the auto default) proceeds
anyway, chela reports it as `compact_veto_overridden` with the hook's reason;
`compact_hook_failed` means only that the hook could not run (spawn error,
timeout). When both happen in one attempt, `compact_hook_failed` is reported and
its reason also carries the overridden veto. A fail-closed block outranks both,
and its reason carries any earlier infra failure or overridden veto after
`; earlier: `. When several hooks fail, every reason is kept, joined with `; `:
each is clipped to 72 characters with a `…`, at most three are listed, and the
rest are counted as `(+N more)`, so the 512-character cap never drops one
silently.

A blocked automatic compaction above 95% occupancy ends the turn rather than
sending an oversized request. A blocked manual `/compact` prints only the
hook's own block reason — on stderr, and in the text-mode pane as
`✗ /compact blocked by PreCompact hook: <reason>` followed by a fresh prompt;
there is no separate completion line, since the hook has already said why it
did not run.

Example operator gate:

```json
{
  "hooks": {
    "PreCompact": [
      {"matcher":"manual", "command":["/usr/local/bin/precompact-gate"], "timeout_secs":5, "fail_mode":"closed"}
    ]
  }
}
```

`PostCompact` accepts the same `matcher`, `command` and `timeout_secs` config
fields as `PreCompact`, but not `fail_mode`: `PostCompact` is advisory on
every trigger, never blocking, so a config with `fail_mode` set on a
`PostCompact` entry is rejected at startup rather than silently ignored. Its
stdin carries the same `hook_event_name: "PostCompact"`, `trigger`,
`session_id`, `cwd`, `custom_instructions`, `transcript_path` and (when on)
`ledger_digest` fields as `PreCompact`, plus
`tokens_before`, `tokens_after` and `outcome` (the compaction's own outcome
label). It runs only when compaction actually freed room — not on `Declined`
or `NothingToSummarise`.

Every matching `PostCompact` hook's stdout is stripped of control, bidi-
override and zero-width characters (the same filter applied to the
`PreCompact` hook's `reason`), then concatenated into one combined text,
capped at 4096 bytes in total (not per hook) with a `\n[truncated]` suffix if
the combined text is longer; once that budget is used up, later hooks are not
run. The combined text is inserted exactly once as a tail user message for
the next model request (signalled once as `post_compact_context_added` with
its byte count) — it becomes ordinary conversation history, resent to
the model on every later request and persisted in the session store, so
treat anything a `PostCompact` hook prints as content, not a one-shot log
line; do not print secrets to its stdout. Nonzero exit, a timeout or a spawn
failure warn on stderr, notify the observer (`post_compact_hook_failed`) and
contribute nothing to the combined text — the compaction that already ran is
never undone.

On goko, these hooks are not written by hand. `soul-orchestra deploy` (W3-5,
soul-orchestra#1589) installs one shared `PreCompact` and one shared `PostCompact`
entry into `${CHELA_HOME:-~/.chela}/config.json` for chela-preferred agents. Both
entries call a single dispatcher, which finds the agent's gate at
`$PWD/.claude/hooks/precompact.sh`, so the pane's working directory must be the agent's
home.

- Before a manual `/compact`, it runs the agent's SO#1338 freshness gate and, with the
  shipped registration (no `fail_mode`), refuses the compaction when the gate blocks,
  crashes or exceeds its own 10 s limit. An auto-compaction always proceeds.
- The gate is best-effort, not a guarantee. Whenever the dispatcher itself cannot
  complete (it cannot find or trust the gate, a needed tool is missing, the gate's
  output is unusable, the working directory is not an agent home), the compaction
  proceeds and chela shows nothing, because it reads a hook's stderr only on a nonzero
  exit. If chela kills the dispatcher at its registered 15 s limit or cannot spawn it, the
  compaction also proceeds, but chela warns (`compact_hook_failed` for PreCompact,
  `post_compact_hook_failed` for PostCompact).
- After a compaction that freed room, the dispatcher's output is added to the model's
  next request as post-compact orient text (chela prints only a byte count, not the
  text), and it tries to type SO#1355's resume line. Both are best-effort: the orient
  text is absent when the dispatcher cannot complete or is killed. The resume line is
  typed only when `/pre-compact` queued the compact, and it can be dropped without
  notice (stale marker, pane mismatch, a failed or timed-out gate, a pane in copy-mode
  or gone).

The failure cases are listed in soul-orchestra `docs/precompact-hooks.md`. The
dispatcher's own warnings go to a stderr that chela does not show, so most of them leave
no record; only the gate's resume branch logs, to `precompact.log`. The `/pre-compact`
skill can type `/compact` into a chela pane the same way it does for a Claude Code pane.

## `ledger_digest` (`off` | `shadow` | `on`)

`"ledger_digest": "off" | "shadow" | "on"` in `config.json`, or `CHELA_LEDGER_DIGEST`
(the env wins; an empty value in either place means unset). The default is `off`: the hook JSON is
unchanged, the model request is unchanged, and the task ledger is never opened. In `shadow` mode every
compaction adds a `ledger_digest` field to the `PreCompact` and `PostCompact` stdin, built once per
attempt from the task ledger of the session's canonical working directory; nothing is added to the
model request or the session, so a hook can compare it with its own task state. `on` does everything
`shadow` does and also appends the ledger digest to the model request as its own framed block in the
request tail, after the goal and task state. The block goes only into the per-request provider tails
(Anthropic, OpenAI-compatible, Codex): the `agent/` subprocess's spawn-time system prompt excludes it
(that prompt is frozen at spawn and carries task state only); the compaction hook JSON still carries
its own `ledger_digest` field (in the hook stdin). It is
recomputed at most once per user turn and once
per compaction (never per loop iteration), is never written into `TaskState` or the session store,
and its inner text is at most 4096 bytes: the fixed framing line (the facts are data, not
instructions), then `now_ms=<epoch ms>`, then the sanitized digest text. The prompt block is cut at
the last newline with `(truncated: prompt cap)` appended when longer; the digest text inside it
carries its own, separate cap and ends in `(truncated: digest cap)` when the digest itself was cut.
The block is fenced by
`[chela ledger digest nonce=<N>]` … `[/chela ledger digest <N>]`, where `<N>` is the first 16 hex
digits of the SHA-256 of the inner text, so a forged closer inside a queue name or reason cannot
end the block. When the digest cannot be made, `on` renders the fixed line
`ledger digest unavailable: <kind>` so silence never reads as "no tasks". Hermetic runs force `off`
and say so on stderr.

```json
{"ledger_digest": {"text": "queue q: blocked=1\n  blocked #1: waiting for review\n",
                   "queues": 1, "in_flight": 0, "expired_unreclaimed": 0, "truncated": false}}
```

`text` is bounded and stripped of control, bidi and zero-width characters, but it is worker-written
text: treat it as untrusted and never echo it into a prompt outside the framed block above. `in_flight` counts leased and running
tasks. With no ledger tables or no tasks the digest is present and empty (`"queues": 0`). If the
digest cannot be made the field is `{"error": "<kind>"}` with a fixed kind (`no_session_store`,
`cwd_unresolved`, `invalid_cwd`, `missing_db`, `permission`, `locked`, `readonly_wal`, `corrupt`,
`cannot_open`, `disk_full`, `io_failure`, `other`, `inconsistent`, `unreadable_field`, `clock`, `sql`, `io`,
`store`, `ledger`),
so an absent field means only that the mode is off. A failure never blocks compaction; it is
reported as a `ledger_digest_shadow_failed` notice and once per session on stderr. In `on` mode,
`ledger_digest_failed` is emitted once per failure kind. On the digest path (turn-start `on` block, compaction hook field,
the stderr warning and both notes) failure diagnostics omit ledger-derived
text. The model-visible turn-start text and the hook field are kind-only; the stderr warning and
the two notes carry `kind: detail`, where the detail is a fixed phrase, a SQLite error-code
description, or open-path detail redacted as below (never ledger row text), capped at 200
characters. The ledger watch's probe and sweep failure lines use the same fixed `kind: detail`
text (without the cap); its start-up errors (opening the operator's own database) still print
their detail. Database-open detail is redacted with registered secrets before it is capped, and other
SQLite failures report only the error code's description. A successful digest is reported as
`ledger_digest_shadow` with its counts.

The digest reads only the session's own canonical directory: a relative cwd or one that is not a
directory is refused (`invalid_cwd`), and a non-UTF-8 directory is `cwd_unresolved`. Every
user-controlled string in the rendered text passes one fingerprinted allowlist renderer: a queue
name keeps only `[A-Za-z0-9._-]` and a blocked reason only `[A-Za-z0-9 ._,:-]`; every other
character becomes `~`, and an altered or cut string ends with `~` plus 8 hex characters of
SHA-256 of the raw bytes (`a~b~3f2a9c1d`), so two different raw strings never render the same (a
raw `~` counts as altered; a cut string keeps the fingerprint after the cap-sized prefix). A
leased or running row with no expiry shows `leased_no_expiry=N`; `(caps clamped)` means a digest
cap was above its ceiling.

Rows an earlier chela stored under another spelling of this directory are invisible to scoped
reads. The model-bound text then carries only `hidden_legacy_rows: N [unknown=M]
[scan_failed=<kind>]` — never a `≥` lower-bound marker, `(scan capped)`, a cross-project count
or `--all-cwd`. The cap fact and the lower-bound (at-least) signal, with `cross_project`,
`unresolvable_rows`, typed `unknown_causes` and `failed`, live in the structured `hidden_legacy`
payload field and the stderr notice only; the payload also carries `clamped`. The legacy cwd scan
reads its rows before touching the filesystem, never fails on a non-text cwd (counted as
`unresolvable_rows`), and is memoized per process per database path read as raw bytes (so a
non-UTF-8 path is memoized too; single-flight, failures included); the memo has no invalidation,
so a legacy row written by another process after the first scan of this process is not seen
until restart. Each process prints one stderr notice.
