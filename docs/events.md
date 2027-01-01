# Event log (JSONL)

chela always streams NDJSON events to stdout. Set `CHELA_EVENT_LOG=1` to also tee every
event to a log file, so an operator can inspect what a run did after the fact without
having captured stdout live:

```bash
CHELA_EVENT_LOG=1 chela -p "<task>"
# writes: ~/.chela/logs/events-{session}-{timestamp}-{pid}.jsonl
#   session   — $CHELA_SESSION_NAME, else "chela" (sanitized to [A-Za-z0-9_-])
#   timestamp — UTC, YYYYMMDDTHHMMSS
#   pid       — process ID (prevents same-second collision between concurrent runs)
```

Off by default — zero file I/O when the env var is unset. A log-write failure (full disk,
permissions) degrades to a stderr warning and never affects the run or its exit code; only
a failure to reach stdout is treated as a delivery failure.

The first event of a run, `process_start`, describes the session: model, provider, version,
the skills and agent definitions it found (`skills[].description`, and `agents: [{name,
description, source}]` with `source` one of `project`, `user`, `built-in`), and facts
about command tools and framed chat input:

- `bash` (chela#510): `off`, `confined` or `unconfined`: whether commands (`bash`) can run in
  this session and whether they run confined, as the policy this run resolved decides it, so a
  client does not rebuild the rule from the keys below. `off` also covers a preset that could
  not start. A downgraded approval-chat default without credentials reports `confined`: commands
  still run inside the sandbox but can read files it could not protect, as the
  `sandbox_confinement_downgraded` notice explains. Other layers can still refuse or ask.
- `policy`: the policy the run resolved, `headless` or `allow-all`. It is not always the
  `--policy` you typed: with none typed, a run that finds no credential resolves to `allow-all`.
- `confinement_active`: whether the policy engine treats the run as confined to the work
  folder. `false` is not a statement that a write outside the work folder will succeed.
- `sandbox` (chela#465): the preset commands run under (`read-only`, `workspace-write` or
  `danger-full-access`), left out when there is none; `sandbox_default: true` (left out
  otherwise) says chela chose `workspace-write`: for a terminal chat with credentials, or
  for a marked framed approval chat even without credentials.
- `bash_override: true` (left out otherwise): a policy override names the rule that turns
  commands off. That rule exists only when credentials are available (on disk or in the
  environment) and no sandbox is active, so the override changes nothing in a session without
  credentials. It matters when `policy` is `headless` and `confinement_active` is `false`:
  commands can then run unconfined, but other rules can still refuse a call, such as
  calls that need approval, calls made while the session is unattended, and calls after the
  expiry date of an override file entry (`CHELA_POLICY_OVERRIDE` has no expiry). With `confinement_active:
  true` commands are confined regardless; with `policy: allow-all` there is no rule to lift.
- `commands` (chela#609): the slash commands this session takes as signed `command` frames
  (`status`, `bg`, `bg_stop`, `skills`, `model`, `tasks`, `orchestrate`, `goal`, `compact`, `retry`,
  `changes`, `diff`, `undo`, `redo`).
  Proactive approval sessions also list `proactive`, and unattended ones list `proposals`.
  With the approval channel, a frame for either command when its flag is off gets
  `command_reply` with code `unavailable`. With `--allow-chat-commands` and no
  `--approval-channel`, `commands` is exactly `["compact", "goal", "bg", "bg_stop"]`. A session
  with work-queue receipts does not list `bg_stop`. Every other command
  name, including `proactive` and `proposals`, in a valid, current frame gets `input_ack` with
  status `rejected` and reason `no_human_channel`, with no `command_reply`. Without either flag, `commands` is left out.
- `steer: true` (chela#761): the framed session accepts signed `steer` frames, with
  `--approval-channel` or `--allow-chat-commands`. Otherwise it is left out.
- `steer_outcomes: true` (chela#763), advertised alongside `steer: true`: steers support
  `only_this_reply: true` and `steer_applied` receipts.

`steer_applied {input_ids}` lists newly applied framed steers, by their
`input_ack.input_id`, in the order they enter the conversation of the running reply. It is
written just before the request that first includes them. It does not imply that the request
was sent or answered (the turn's error tells that) or that the model acted on the steer.
An applied steer stays wherever the reply's history is kept; rolling a failed request back
drops it. Give every steer a new id: receipts and rejections name steers by id only.
It needs no input-events opt-in and is never emitted for a plain Terminal steer. After
rollback a retry can include the same steer without repeating its receipt. A steer with
`only_this_reply: true` never becomes a prompt: it is rejected with `steer_unavailable`
if it cannot enter the current reply, or with `not_delivered` if it was accepted but not
applied when that reply ended. An applied reply-only steer gets no later rejection.
See the framed input protocol in [DESIGN.md](DESIGN.md) for signing and legacy fallback.

`goal_state {input_id, state, text?, saved?}` follows a framed `/goal` command (show, set or
clear) and precedes its `command_reply`. `input_id` is the command frame's id, as in
`steer_applied`. `state` is `set` or `none`. `text` (the whole goal made safe to
show, as in the reply: secrets masked, tabs as spaces, invisible characters dropped; its line
breaks are kept) and `saved` (whether the session store was read and holds this goal) are
present only for `set`. It reports the state after the command, so a refused or failed change
still tells what the goal is now. It is never emitted for a plain Terminal `/goal`. A stored
goal that cannot be loaded ends the start with `goal-load-failed`, so it is not a state here.

`bg_state {input_id, state, items?, queued?, omitted?}` follows a framed `/bg` command with
empty arguments and precedes its `command_reply`. `input_id` is the command frame's id.
`state` is `ok` or `unavailable`. With `ok`, `items` lists running background agents and
monitors: at most 50, agents first, then monitors, oldest first. Each item has `kind`
(`agent` or `monitor`), `id`, `label`, `age_secs` and, when it differs from the age,
`idle_secs`. A monitor also has `source`: `session` for the session's own executor or
`bridge` for an `agent/` model's policy bridge, and `target`, an opaque string for `bg_stop`
(`monitor:session:0000000a:1767225600000` or `monitor:bridge:…`). Agents have no `target`.
Labels and ids go through the same
redaction as `/bg`; labels are at most 200 characters and ids at most 128. `queued` counts
background helpers accepted and not listed in `items`: waiting for a running slot,
starting, or just ending. `omitted` counts items over the 50-item limit. "Nothing running"
is only `ok` with empty `items`, `queued` 0 and `omitted` 0; the prose reply says
`Background: N waiting or starting` when no rows are listed and `queued` is N, and adds
`N more waiting or starting` after the rows when some are listed. `unavailable` carries no
other field and means a source could not be read; it never means nothing runs. The reader
answers this command itself, during a turn too, without a model request or the work queue,
except when work-queue receipts are on (`--approval-channel` and `CHELA_INPUT_EVENTS=1`):
then the session keeps `bg` on the ordinary queued path (`input_received`, `input_taken`
with kind `command`, then its `command_reply`) and emits no `bg_state`. It is never emitted
for a plain Terminal `/bg`; `/bg` with non-empty arguments keeps its usual reply and emits
no `bg_state`.

`bg_stopped {input_id, target, outcome}` follows a framed `bg_stop` and precedes its
`command_reply`. `target` is the trimmed request target, a monitor's `target` from `bg_state`.
Anything of another shape, an unknown source, an id that is not 8 lowercase hex digits, a time
that is not a plain u64, or a target over 80 bytes is refused `malformed` and stops nothing.
`outcome` is `stopping` (the request was taken, or an earlier user stop already was),
`already_finished` (the program ended, its time limit has passed, its end is being handled for
another reason, or it is finished; `bg` can still list it for a moment), `not_found` (no such id, or the start time does not match a live monitor), or
`unavailable` (the supervisor is closed, or the stop panicked). `stopping` means only that the
request was taken: a client reads `bg` again to see the monitor gone. A program that ignores
SIGTERM is killed after the grace time. A user stop's finished result keeps its output for
`monitor_check`, marked `stopped_by_user`; it is not `timed_out`. The reader answers `bg_stop`
itself, during a turn too, without a model request or the work queue. With work-queue receipts
on (`--approval-channel` and `CHELA_INPUT_EVENTS=1`) a well-formed one is refused
`unsupported_in_this_phase` (a malformed one `malformed`, as always), it never enters the queue, and `process_start.commands` does not list it.

An `/undo` or `/redo` emits one `turn_files` event with `turn` (the selected turn number,
or `null` if none could be selected), `action` (`undo` or `redo`), and `files` (a list of
`{path, result}` objects). It never includes file contents. Framed file commands also send
one `command_reply`. `/changes` and `/diff` only reply; neither emits `turn_files`.
A `/diff` reply has code `ok`, `partial` if some selected files could not be shown,
or `refused` if none could be shown. Its lines can include redacted hunks.

A wake turn uses the normal turn events and adds `wake_source` to `task_start`.
It emits no `input_taken`. Each hard STOP hold reports one `killed_by_switch`, even if
wakes never armed or `/proactive resume` is the next command. Removing the file does not
report it again. A held goal reports `goal_wake_held`, and an exhausted wake budget reports
`budget_exhausted`.

A key is left out when there is nothing to report or the value is not known. The path and
the body of a definition file are never sent. A name is listed only when it has a plain
shape, no run of more than 16 letters and digits, is not a UUID or a long (20 or more letters
and digits) name that holds a digit or a mixed-case run, and redaction leaves it unchanged. This
is a heuristic that errs towards not listing: some harmless names are not listed while the
skill or agent itself still works. At most 200 skills are listed (`skill_count` is the whole
count), and the descriptions of one start are read up to 2 MB of first-line text in all: a
description past that is left empty, never cut before redaction. When the `agent` tool cannot
be built (a sub-agent context error), `agents` is left out. A description is the author's own first line,
redacted by pattern and cut at 200 characters, so text the author wrote, including a path
they typed, can appear. Example (shortened):

```json
{"type":"process_start","model":"claude-sonnet-5","provider":"anthropic","interactive":true,"skill_count":1,"skills":[{"name":"recap","source":"project_commands","description":"Summarise the session"}],"mcp_server_count":0,"agents":[{"name":"Explore","description":"Search agent, intended read-only","source":"built-in"}],"policy":"headless","confinement_active":true}
```

Ordinary redaction also looks for registered values and vendor-prefix tokens across hidden
characters within each piece of text. It reads invisible Unicode format characters, other
zero-width characters (such as some combining marks), Hangul fillers, raw ESC and C1 controls,
and JSON Unicode escapes for those characters. It also reads ESC and C1 terminal sequences,
including unfinished tails, with ESC written literally or as `\u001b`, `\x1b`, `\033` or `\e`,
and C1 introducers written literally or as JSON Unicode escapes. This pass keeps real breaks
and does not read other C0 controls, bare bracket tails, HTML entities, or other escaped
controls; the separate whole-text check covers more forms. A word glued to a vendor token
across a colour sequence can be masked with the token. Three cases keep the second half
readable here: a token that is already complete before an invisible character, a terminal
sequence that never ends inside the credential, and a terminal title that holds a backslash
followed by `0` or by `u`, `x`, `e` or `a` in either case.

Whole-text withholding is off when `CHELA_SUBAGENT` is set. Otherwise, if ordinary redaction
may still show a registered value or vendor-prefix token split by hidden characters, it can
replace the final `message.text`, `tool_result.output`, or the paired error text with
`[REDACTED:unaligned]` (chela#601). The text error line keeps its `✗ [<code>] ` prefix and
replaces only the message. A run touching a recognized redaction marker withholds the text
if it contains only ASCII letters, digits, underscores, hyphens and hidden forms, with at
least eight token characters and one hidden form before the end farther from the marker. A
`[REDACTED:…]` marker chela did not write, in a text that also holds a split value, withholds
the text too. An error can be withheld even if
shortening removed the credential.
A literal backslash and letter can look like a hidden form, so a Windows path with a folder name
that starts like a vendor token (`sk-…`) can be withheld without a credential.
A withheld tool result is plain text, not the tool's usual JSON. The final `message` supersedes
its `message_delta` previews, which keep their ordinary redaction. The same rule applies to
approval display text: a withheld action is refused, while a withheld reason shows a marker in
`reason_display`.

Other startup notices:

- `secrets_config_failed` (chela#609): a non-fatal `error` event (`fatal: false`) sent
  after `bash_unavailable` when an approval chat keeps its default `workspace-write`
  preset, the sandbox could not start, and the secrets config failed to load. It is not
  sent when the sandbox starts but cannot protect secret files. The fixed `message` is
  `The secrets config failed to load.`; it does not include a path or the underlying error.

`subagent_end` can include a `reason` for a failed, timed-out or interrupted run. For an
ordinary nonzero exit, it shows the first non-empty line of the fatal event message, or,
without one, the last clear error line from stderr or just the exit status. The diagnostic
is redacted before choosing a line or cutting it to 200 characters; the known child log path
is replaced by `[child log]`. If the diagnostic was already clipped when read, the reason
says it was too long to show. The field is absent on success; older clients can ignore it.
`chela-tui` clips the reason to fit the row and the Agents panel.

Tail a log human-readably with `jq`:

```bash
tail -f ~/.chela/logs/events-*.jsonl | jq -r '"\(.type) \(.text // .name // .message // "")"'
```
