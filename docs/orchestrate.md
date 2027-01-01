# Orchestrator mode

Use `chela orchestrate --batch FILE` from the project directory. A batch is identified by
its canonical working directory and `batch_id`; use that same directory for reports and
`tasks` commands. Intake validates the whole file before submitting tasks atomically.

```json
{"batch_id":"docs-pass","max_attempts":3,"tasks":[
  {"key":"readme","spec":{"agent":{"subagent_type":"general-purpose","description":"readme","prompt":"Proofread README.md"}}}
]}
```

The file is at most 1 MiB, with 1–500 tasks and at most 64 KiB per spec. Batch IDs and
unique task keys use 1–64 ASCII letters, digits, dots, underscores or hyphens. Unknown
file and task fields are rejected; `max_attempts` defaults to 3 and can be overridden
per task (1–100). The default worker is `in-process`; native agent definitions are resolved
at dispatch. For `--worker exec-claude --claude-bin /absolute/path/to/claude` or
`--worker NAME`, use specs such as `{"prompt":"Summarise CHANGELOG.md","model":"sonnet"}`.
Named workers are loaded from `$HOME/.chela/workers.toml`, not `$CHELA_HOME`.

**Jobs that cannot run commands.** `--no-commands` (with `--batch` or `--issues`) offers
this run's jobs only tools that neither run a command nor drive another process or session:
file read, search and edit, `http_fetch`, web search, skills and task bookkeeping. `bash`,
`monitor_*`, `agent_*`, `ping_reply`, `await_reply` and every MCP tool are left out, and a
call to one is refused. No config, sandbox preset, `tool_tiers` entry or agent definition
gives one back, and configured `verify_commands` and `test_after_edit` do not run. It needs
the in-process worker; `exec-claude` and named workers are refused. Because jobs write files,
it also refuses to start, before any work, when the work folder is, holds or is inside
`$CHELA_HOME`, `~/.chela`, `$CLAUDE_CONFIG_DIR` or `~/.claude` (so your home folder and its
parents are refused too), or the target of a symlink directly in one of them (a dotfiles repo
your `settings.json` links to, for example): exit `12`, with `protected_work_folder` in the message. It is chosen
per run and not recorded: pass it again when you rerun a batch. Setting `CHELA_NO_COMMANDS` to
any value, even `0` or empty, turns the same limit on. What it does not cover: your hooks still
run, and MCP servers marked `allow_in_children` are still started (their tools are not
offered); `--mail-to` still sends each job's result to the session you name; a job can
still write files that you or your tools later run, and can still send
data over the network; other folders whose files programs act on (`~/.config`, for example)
are not refused, and symlinks deeper inside a settings folder are not checked. A client asks `chela doctor --json` and reads
`orchestrate_no_commands`; an older chela has no such key and refuses the flag.

**Sandbox level of the jobs.** `--sandbox read-only|workspace-write|danger-full-access` (with
`--batch` or `--issues`) runs every job of the batch at that level, the presets of a chat's
`--sandbox`. The strictest of the flag, the level the batch already kept, and `sandbox.preset`
in `config.json` is in force. A rerun or resume needs no flag, a stricter level tightens the
record from then on, and a looser one changes nothing. If only the config sets a level, nothing
is recorded. Deleting or emptying the batch's lock records under `orchestrate-locks/` forgets the
level. A cut final line is read as the strongest level it could have recorded; the batch
still keeps all stricter levels from complete lines. A level kept in a legacy lock record
stays in force while that record exists; it is not copied and the legacy record is not changed.
On Unix, the lock directory and its parent are synced before submission too.
A malformed or oversized record refuses the run and asks for a new `batch_id`; an I/O error
names the operation that failed.
A chela without this feature ignores the kept level.
If the sandbox cannot start, the batch exits `1` with the reason in fixed words before recording
any tasks, though a fresh `--issues` batch fetches the issues first (a resumed one does not
fetch). This sandbox option needs the in-process worker: `exec-claude` and named workers are
refused, also for a batch that already has a confining level. Without the flag and without a
recorded level nothing changes. A client asks `chela doctor --json` and reads
`orchestrate_sandbox`.

Rerun the same file with the same worker to resume a batch. Changing membership,
attempt limits or even whitespace inside a recorded spec requires a new batch ID.
Worker binding checks dispatch history only: the worker can change before the first
dispatch, and editing a named worker's binary or model affects undispatched work.
Dispatch is one at a time per process unless you pass `--max-parallel` (below). A second `chela orchestrate --batch` on the same
batch (canonical directory and `batch_id`) is refused before intake with exit `2` and
`another chela orchestrate is driving batch ID (lock PATH); not driving`. The guard is an
advisory `flock` on `orchestrate-locks/` next to `sessions.db`, held for the life of the
process and released by the OS on exit or crash. The filename is `<cwd-hash>-<batch_id>.lock`,
where hashes are the first 16 hex digits of SHA-256. An ID containing uppercase letters instead uses
`<cwd-hash>-<lowercase batch_id>+<id-hash>.lock`. If its old path exists, the driver also locks it
and honors the stricter of the two records, without writing to the old file. On a case-folding
filesystem the old path can still alias a lowercase batch's lock, so it can make the uppercase
batch busy. The guard assumes a local filesystem and does not affect `--report`. Exactly-once
evidence concerns terminal **ledger transitions**, not external effects: reclaiming an expired
lease can run the worker again.

SIGINT, SIGTERM and SIGHUP stop new dispatches. A worker that reports interruption during the
grace period returns to the queue without spending an attempt; a finished, failed or held task
keeps its outcome. If the grace period expires first, normal lease expiry rules apply. The same
stop behavior applies to `chela supervisor run`. The interrupted run still exits `130`.

To rerun a failed or cancelled task, use `chela tasks retry ID [--reason TEXT]`, then rerun the
same batch file. Retry resets the attempt counter, retains the task's sandbox and budget settings,
and requires fresh approvals. Both a resumed interrupted task and a retried task start from the
beginning: work they already did may be done twice.

`--mail-to SESSION_ID` (with `--batch` or `--issues`) mails each accepted (`done`) result that
this run finishes to that session. The session must exist in the run's directory; this is checked
before any task is submitted, and a bad id exits 2. The mail is labelled and fenced as untrusted
data. A worker summary is already cut to at most 500 characters, before the 2048-byte cap of the
mail applies. Each result is mailed at most once. A mail that cannot be sent prints `[chela]
orchestrate ID: task N output not mailed (TOKEN)`, is not retried and does not fail the batch.

`--max-parallel N` (with `--batch` or `--issues`; an integer 1–8, default `1`) runs up to N
tasks of one batch at once. Batches have no task dependencies, so any queued task is
runnable and tasks are leased in ledger order. Each slot is a full supervisor with its own
ledger connection and worker, ticked in turn from one thread, so admission, gate checks and
a shared paid-budget carve stay serialized: N workers cannot overspend what one ceiling
admits. `N` is a runtime choice like `--quiet`, not recorded in the ledger; a rerun uses the
value you give it. A task that fails, is lost or crashes never cancels its siblings; the
batch settles when every task settles, with the exit codes below. Without the flag (or with
`--max-parallel 1`) the loop and its output are unchanged. With `N > 1`, stderr gets one
`max parallel N` line (not under `--quiet`), and one warning when the working directory is
inside a git work tree.

- **Paid task budget.** Slots share one budget; each running task holds a carve. A task that
  would be refused only because siblings hold the carves waits until one is released instead
  of failing, so a batch that passes at `1` also passes at `N`. A budget that is genuinely
  spent fails the task as it does at `1`.
- **Shared checkout.** All workers run in the batch's working directory. Tasks that edit
  files must be file-disjoint, or create their own branch or worktree in their prompt;
  concurrent `git` commands in one checkout can collide on index locks.
- **Resources.** N workers multiply CPU, memory and provider quota. Use `3` or fewer on one
  machine. Tasks that push or open pull requests queue on the same CI runners, so use `2` or
  fewer for them.
- **Not this flag.** The older `chela --orchestrate --tasks FILE --max-parallel N` belongs to
  a different command (markdown task files) and is unaffected.

The batch emits progress on stderr, and a ledger report on stdout when settled.
`--quiet` suppresses progress only. A settled batch has no active or runnable queued
work. Batch exit codes, in order of precedence where conditions overlap:

| Exit | Meaning |
| --- | --- |
| `130` | Interrupted by a terminal signal. |
| `2` | Usage/input error, membership/spec/worker mismatch, unknown named worker, or another driver already holds the batch lock. |
| `1` | Startup failure, a `--sandbox` level that cannot start, or foreign-worker preflight refusal (before intake). |
| `12` | `--no-commands` refused the work folder (`protected_work_folder`), before intake. |
| `10` | Internal error, including five consecutive status read failures or an empty scope after intake. A report write or render failure after settlement also returns `10`, overriding the settled exit code. |
| `7` | Settled with a gate waiting for a human, even if another task failed or is stuck. |
| `1` | Settled with a stuck, failed, or cancelled task and no gate wait. |
| `0` | All tasks done. |

A job with an eligible irreversible command request waits for approval if its worker ends with
`done` (even with `success: false`) or text (even whitespace), including text cut off by a dropped
stream or a length limit. An answer with no content, a provider error, or a run cut short by a
budget or turn limit fails the job. A supervisor stop is handled as described above. The worker's
summary is in the result that
`chela tasks show ID` prints. With no waiting request, `done` with `success: false` fails for a
direct model; an `agent/` task still ends `done`.

For a gate wait, review with `chela tasks show ID`, then follow the report's applicable
hint: `chela tasks approve ID` (add `--repeat` when requested) or
`chela tasks deny ID --reason "why"`. The first recorded verdict wins; if it's already
recorded but requeue did not finish, retry that verdict, not the opposite. Rerun the same
batch file to resume. `stuck` means no actionable gate or no runnable attempts left;
it is not a terminal transition; recover it with `chela tasks cancel ID`, then rerun the batch
(the report counts it as `cancelled`, exit `1`).

`chela orchestrate --report BATCH_ID [--json]` reads the same ledger projection without
starting workers; it can show active work too. Exit `0` means rendered, `1` means missing
store/batch or read failure, `2` means invalid arguments or a queue-scope conflict, and
`10` means output/render failure.
Reported cost is from the latest result, not lifetime spend; unknown costs make the total
partial. Elapsed time is the ledger span once all tasks are terminal. `tasks show` labels
`dispatch_started` rows with the selected worker (`unknown` for older rows); this records
an attempt, not proof a child launched.

JSON fields (optional values are `null`):

- `batch_id`, `elapsed_ms`, `mail`, `gate_scope` (sentences keyed by worker kind), and
  `totals` (`done`, `failed`, `cancelled`, `waiting`, `stuck`, `active`, `queued`,
  `reported_usd`, `cost_partial`).
- `tasks`: `id`, `key`, `status`, `attempt`, `max_attempts`, `dispatches`, `approval`,
  `title` (issue title, then agent description, then first non-blank prompt line, otherwise null), `answer` (stored summary, only for `done`),
  `created_ms`, `started_ms` (first lease), `ended_ms` (terminal transition),
  `latest_reason` (`null` for `done`), `latest_detail` (stored summary, only for a task that failed with it),
  `latest_reported_cost`, `cost_partial`. Title, answer, reason and detail are redacted,
  made single-line and cut to 200 bytes at a UTF-8 character boundary. Cost contains `usd`,
  `input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_creation_tokens`,
  `unpriced_calls`, and `usage_missing_calls`. Zero-valued cache and call counters
  are omitted.
- Dispatches: `id`, `attempt`, `worker`, `launched` (a start row exists), `gate_decisions`,
  `budget` (availability), and best-effort `budget_observations` (`event_id`, `phase`,
  `carved_micros`, `reported_actual_micros`, `partial`, `overrun_micros`). Gate decisions
  contain `event_id`, `point`, `decision`, `by`, `actor`, `human`, `reason`,
  `consumed_human_event`, `approves_dispatch_id`, `action`, `command`, and `command_sha256`.
  Gate events are attributed by dispatch ID, not attempt number. `mail` lists mail rows
  stamped with that dispatch id (`id`, `seq`, `sender`, `state`; never the body). The
  top-level `mail` string says `not available` when the store has no `mail_dispatch` table.
- `approval`: `review`, `approve`, `deny`, `not_approvable`, and `verdict`. A missing
  command is not an offered action. Raw specs, results, event payloads and lease tokens
  are not part of this report.

Read-only `chela orchestrate --list [--json]` shows batches in the current canonical
working directory, newest by creation time first. It succeeds with an empty list if
there is no store, ledger, or batch. Only tasks with a batch ID are counted. JSON has a
`batches` array and a `truncated` boolean; both forms indicate when the 200-batch limit
leaves entries out. Each entry has `batch_id`, `tasks` (count), the seven state counts
under `counts` (same as report totals), `created_ms` (earliest task creation), and
`updated_ms` (latest task update). An unreadable batch has only `batch_id` and `error`.

**Gate scope.** For `in-process`, chela gates dispatch, result acceptance, and recognized Git/GitHub CLI commands in `bash`/`monitor_start` (a command-text check); it checks agent launches lexically in `bash`, `monitor_start`, and skill `run`, and refuses native delegation tools in supervised children (see [Irreversible actions in supervised children](supervisor.md#irreversible-actions-in-supervised-children)). For `exec-claude` and named foreign workers, chela gates dispatch and result acceptance only, not tool calls inside Claude.

## From an interactive session

In a plain `chela --interactive` session (Linux and macOS), a typed `/orchestrate` line starts
and manages a batch without leaving the prompt. The batch is a detached `chela orchestrate`
child, so the session is never blocked and nothing runs in-process.

- `/orchestrate --batch FILE [flags]` or `/orchestrate --issues N,... --repo OWNER/NAME --batch-id ID --gh-bin PATH [flags]`
  takes exactly the `chela orchestrate` flags (including `--max-parallel`), validated by the
  same parser. Arguments split on whitespace, so a path with spaces is not supported;
  `--report` is refused (use `status`). The typed line is the consent: one line prints the
  batch id, worker, task count, pid and log path. A batch already driven elsewhere is refused
  before spawning (the child still takes the real lock).
- `/orchestrate status` lists the batches this session started; `/orchestrate status ID` prints
  the read-only report of any batch in this directory.
- `/orchestrate stop ID` sends `SIGTERM` to the process group of a batch this session started
  (never to any other pid); the batch stops after its grace period and exits `130`. A second `stop` on a batch already
  signalled sends nothing (a second signal would force the child to exit at once).
- A finished batch prints `[orchestrate] batch ID exited N (pid PID)` before the next line you type, or when the session ends; until
  then it stays an unreaped process (at most one per started batch). Run files in
  `orchestrate-runs/` are not pruned.

The child runs in its own session, with this session's environment minus the same startup and
grant keys every supervised child loses, and without `CHELA_INPUT_EVENTS` or `CHELA_TERMINAL_CHAT`. Its
stdout and stderr go to `orchestrate-runs/` next to `sessions.db` (directory `0700`, files
`0600`). It outlives `/exit`: `/exit` lists the running batches (`chela-tui` too, on every quit) and `kill -TERM -PID` stops one.
A session started with `--sandbox`, `--policy`, `--profile`, `--mcp`, `--no-gh`,
`--no-user-instructions`, `--proactive` or under an attended parent refuses `/orchestrate`, because the batch builds its worker context from
configuration defaults and would be wider than the session; run `chela orchestrate` from a
shell instead. A sandbox set only as `sandbox.preset` in `config.json` refuses nothing here.
The chat's sandbox default applies to in-process batches without a recorded level unless the line sets
`--sandbox` or `--no-commands`. In an approval chat with the default, every external worker is
refused regardless of `--sandbox`, because external workers cannot be confined. Run
`chela orchestrate` from a shell instead.
Commands in a batch using the chat default run inside the sandbox without asking, even when credentials are present.
A batch follows the hooks that `config.json` holds when the batch starts, not those the session read at its own start. If the hooks change while the batch runs, each later task fails with `hooks_changed` and runs nothing. The task's failure message tells you to restore the hooks or keep the new ones. Find the failed task's ID with `chela tasks list`, run `chela tasks retry <id>`, then start the batch again.
The workers of a batch that `/orchestrate` starts run their commands **without asking through the
approvals of this session**, also when the session itself asks before every command. The one
exception is an irreversible command such as `git push`: it is refused, and the job waits for
`chela tasks approve ID` or `chela tasks deny ID` only under the conditions of the gate paragraph
above (its worker ends with `done` or text; otherwise the job fails). A `--batch` path must be a
regular file. A wake turn or a pasted text with any line break is never read as this command.

Replies go to stderr in the plain REPL. In `--output-format stream-json` (how `chela-tui` runs
the session) each reply is one `command_reply` event (`command`, redacted `lines`), which
`chela-tui` shows as dim transcript lines. `/status`, `/bg`, `/skills [prefix]` and `/model`
reply the same way there (`command` is `status`, `bg`, `skills` or `model`), so every stdout
line of such a session is JSON; in the plain REPL they are drawn as before. With framed input
(`--input-format stream-json`) and `--approval-channel` the same commands come as signed
`command` frames, with the same rules and replies. There `/goal` and `/compact` answer with a
`command_reply` too, which has a `code` (`ok`, `refused`, `failed`, `nothing_to_compact`,
`interrupted` or `blocked`), and `/retry` runs a turn or answers with an `error` event, code
`retry_failed`. In the `chela-tui` transcript, a row of model text that starts with a box-drawing or block character, another vertical bar, or `●` `■` `▶` `○` is shown with a leading backslash, so it cannot pass for chela-tui's own rows (in ASCII mode only `^` and its lookalikes are treated so). The `status` reply
has the model, auth, policy, cost, context, skill and MCP rows (the turn count and the elapsed
time are in the turn events), a `skills` reply lists at most 200 skills and then counts the
rest, and a `/model <name>` switch is still its own `model_switch` event, followed by the one
reply. The sentences are those of the plain REPL (`Background: nothing running`,
`No skills matching "x".`). `/status` and `/bg` take no argument: a one-line `/status <text>`
or `/bg <text>` runs the command, ignores the text and says so in its first line (it is never
sent to the model); a pasted text with a line break is still a turn. The plain REPL's `/skills`
prints each name and description as one clean, redacted line, as the stream-json reply does.

`/tasks <args>` runs `chela tasks <args>` for you, so a gate decision needs no shell:
`/tasks list`, `/tasks show ID`, `/tasks approve ID`, `/tasks deny ID`, `/tasks cancel ID`.
It is the CLI itself (same flags, same errors), with the same environment rules as the
`/orchestrate` child, stdin closed and a 30 second limit after which it is killed. Its stdout
and stderr are shown redacted (at most 200 lines), followed by `[tasks] exited N` when the exit
code is not 0 (for example a usage error). The same one-typed-line rules apply (a wake turn or a
paste is never this command), and a session that refuses `/orchestrate` for CLI restrictions
refuses `/tasks` too: `approve` can release a gated task that session could not have started.

`/tasks` splits what you type on whitespace and has no quoting (the same rule as `/orchestrate`),
so `--reason "too risky"` becomes three words and the CLI rejects it. `chela tasks deny` and
`cancel` take `--reason TEXT` as a separate word (there is no `--reason=TEXT` form), so
`/tasks deny 1 --reason too_risky` works; a reason with spaces needs `chela tasks deny 1 --reason
"too risky"` from a shell. A failed command shows its first 20 lines and how many were left out
(a successful one shows up to 200); a line longer than 4096 bytes is cut with a marker. The REPL
waits for the child (up to about 34 seconds: the 30 second limit plus up to 4 seconds to collect
its output) and Ctrl-C does not cut that wait short. `chela-tui` scrubs each reply line again
before showing it.

## Issue intake

```
chela orchestrate --issues 253,254 --repo OWNER/NAME --batch-id ID --gh-bin /abs/gh \
  --worker exec-claude --claude-bin /abs/claude        # or: --agent NAME for in-process
```

Instead of a JSON file, chela fetches 1–50 distinct issues with `gh api repos/OWNER/NAME/issues/N`
(`--gh-bin` is an absolute path; chela opens no sockets and reads no token itself; it forwards
`GH_TOKEN`/`GITHUB_TOKEN` to `gh` when set). `gh` runs with a cleared environment that keeps only
`HOME`, `GH_TOKEN`, `GITHUB_TOKEN`, `XDG_CONFIG_HOME`, the proxy variables (`HTTPS_PROXY`, `HTTP_PROXY`,
`NO_PROXY` and their lowercase forms) and the CA locations (`SSL_CERT_FILE`, `SSL_CERT_DIR`), in its own
process group, with a 1 MiB output cap and a 30 s limit. On timeout the whole group is killed, so a
grandchild that holds the output pipe cannot hang chela. `--repo` is matched against the issue URL
without regard to case. Each issue becomes
one task with key `issue-N` and 3 attempts; the key, attempts and worker come only from the command line.

- **Team authors only by default.** An issue whose author association is not `OWNER`, `MEMBER` or
  `COLLABORATOR` is refused; `--allow-external-author` admits it. Anyone can open an issue on a
  public repository, so the override means you accept their text reaching a worker.
- **Issue text is data.** The title and body are sanitised (control, bidi and invisible
  characters become spaces), capped (title 200 bytes, body 16 KiB with a `[truncated N bytes]`
  marker) and placed between `<<<ISSUE-TEXT nonce` / `ISSUE-TEXT nonce>>>` markers under a chela-owned
  instruction that says the text is untrusted. The nonce hashes the final text, so the body cannot
  contain its own closing marker. This is structure, not a promise that a model will ignore hostile
  text; the capability ceiling and gates still decide what a worker may do.
- **All or nothing.** Every issue is checked (number and URL match the request, state `open`, not a pull request, author)
  before anything is written; one failure exits `2` with the issue number and a fixed reason, no `gh`
  stderr and no issue text.
- **Resume without fetching.** Once the batch exists in the ledger, a rerun with the same issue
  numbers rebuilds it from the recorded specs (`using recorded snapshot (no fetch)`); edited issues
  and a failing `gh` change nothing. A different issue set is the usual membership error.
  The recorded values win for `--repo` and `--agent`; if the new command line differs, one stderr
  line per flag says `orchestrate: resume uses the recorded <flag> (<recorded>); the new value <new> is
  ignored`. `--allow-external-author` is not recorded, so passing it on a resume only produces that
  warning. The `fetched #N` lines appear only after every issue passed. The batch driver lock needs
  the working directory the supervisor resolves, so it is taken after intake, not before.
- `--agent NAME` (the subagent type) is required with the in-process worker and refused with others.
  A `--gate-file` that cannot be loaded stops the run before any `gh` call.

## Operator gate file

`chela orchestrate --batch FILE --gate-file /absolute/path/rules.toml` adds your own rules to
the gates. It is optional: without the flag the default policy applies, exactly as before. Rules
can only **restrict**: dispatch and accept default to allow, and an irreversible action always
needs a human `chela tasks approve`, even when a rule says `allow`.

```toml
[[rule]]
point = "irreversible"          # dispatch | accept | irreversible
action = "git_push"             # optional; irreversible only (git_push, gh_pr_merge, ...)
decision = "deny"               # allow | need_human | deny
reason = "no pushes from batches"
```

The most severe matching rule wins; matching is exact. The file is strict: unknown keys,
points, actions or decisions, a symlink, another owner, a group- or world-writable file, more
than 64 KiB or 256 rules are refused with exit 2 and a `line N` message before any task is
submitted. Gate decisions in the ledger and report name the file as `rules:<8 hex of its
sha256>`, and `chain` stays `[]` because orchestrate is the root of the gate chain.

Rules apply to new decisions only. A human approval already recorded for a dispatch is honoured
even if a later rule file would deny that point, and resuming a batch that used a rule file without
`--gate-file` prints `orchestrate: this batch used a gate file before; resuming without --gate-file
applies the default gate to new dispatches` (the default gate then applies to new dispatches).
