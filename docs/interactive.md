# Interactive sessions

## Starting a chat

In a terminal, `chela` with no arguments opens the terminal UI when `chela-tui` is installed next to it, and the plain prompt (the same as `chela --interactive`) otherwise. `chela --model <name>` (or `--cwd`, `--sandbox`, `--policy`, each with a value) with no task starts the same chat. Run `chela doctor` first if you are not sure you are signed in.

Here a credential means one of these: a sign-in file from `chela login` (any provider), Claude Code or Codex CLI, or a non-empty `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN`. No other key counts, `OPENAI_API_KEY` included (see [Sandbox configuration](sandbox.md#sandbox-configuration) for the files).

Without the channel, a chat with neither credentials nor an explicit policy uses `allow-all`: without a preset, commands run unasked and unconfined. Pass `--sandbox workspace-write` to confine them; [Sandbox configuration](sandbox.md#sandbox-configuration) explains the startup notice.

A chat that finds a credential and is given no `--sandbox`, `--policy`, `sandbox.preset` or other sandbox grant runs its commands under `--sandbox workspace-write` by default and says so once when it starts (see [Sandbox configuration](sandbox.md#sandbox-configuration)). The terminal UI can answer [approval requests](approvals.md) by default where supported on Linux and macOS. In that mode chela chooses the same sandbox even without a credential. Run `chela-tui --no-answer-approvals` to turn off answering on screen; use `chela-tui --answer-approvals` to also ask before commands that would otherwise run without asking.

When a credential is present and no sandbox is active, the policy refuses commands (`bash`) for the whole session. A chat says so once when it starts and names the option that turns them on (`--sandbox workspace-write`), or, when the default sandbox could not start, the reason.

A script or a pipe is unaffected: `chela` with no arguments, or with only those options, there still prints the usage error and exits 10.

An otherwise clean end to a marked approval chat exits 3 if a provider authentication failure
is still unresolved. Ctrl-C ends a framed session with exit 130. A second Ctrl-C stops
waiting for the turn. On a forced exit, Chela tries to write one final `process_end` with
`reason: "signal"` only after `process_start` was written and only without `--session-dir`.
It won't wait indefinitely for stdout. With `--session-dir`, a forced exit adds no final
event to the spool. Other terminal signals still exit 0 if the session shuts down
normally (delivery failures fail closed).

In plain `chela --interactive`, Ctrl-C cancels the current turn or hints when idle. Press it
twice within two seconds to exit with code 130. At the second Ctrl-C, Chela lists on stderr
up to ten queued lines and the unsent draft (also one that the first Ctrl-C cleared, if you
entered no line after it), with credentials masked and long lines shortened; for an input
over 4 KiB it tells at most the size.
This is a best-effort snapshot: it can miss an unfinished paste, a draft when the signal
came from outside the terminal, or a message already handed to the running turn, and the
list can be cut short or missing when stderr is blocked.

## Prompt files

On Unix, framed clients can attach files you pick, paste or drop by sending a signed
`prompt` with a `files` array. Each of the 1–10 entries supplies an absolute `path`, the
`sha256` of the exact bytes (lowercase hex), and a display `name`. A prompt still needs
text or a skill. No `--approval-channel` is required for `files`. Root-relative
`attachments` still require the channel and can be sent on the same prompt.

Each file is limited to 5 MiB. Chela recognizes PNG, JPEG, GIF, and WebP by their bytes;
otherwise it accepts NUL-free UTF-8 as turn-only attachment text under the shared
100,000-byte text budget. Pictures go only to a model that supports them. Their bytes,
including metadata, are not scanned for secrets; resumed history keeps only size-and-format
placeholders. A refused file refuses the whole prompt; `retry` reads and verifies the files
again. See the [framed prompt files contract](DESIGN.md) for protocol details.

Check `prompt_files` in `chela doctor --json` and `pictures` in `process_start` and a
successful `model_switch_result`. To check candidate models offline, use
`chela models --pictures <model> [<model>...] --json` (up to 600 names, including aliases).
It uses the default registry lookup; it does not see a registry supplied only through a
session's `--model-registry` flag.

## Proactive chat

With `--proactive`, background work, timers and mail can start a turn while the chat is
idle and its goal is active. A turn normally waits for its background agents, but `done`
ends it without waiting. Results delivered in the same turn do not count against the wake
budget or show a `[wake]` row. Your queued input goes first. A wake is a prompt, not a command,
and `/retry` never retries a task goal created by a wake in this session. A typed task
can still be retried if it failed during a wake that continued it. If the last failure
was a wake and there is nothing else to retry, `/retry` says the wake cannot be retried.
Use `/proactive status`, `/proactive pause 5m` or
`/proactive off` to control wakes. A hard STOP stays in force after the file is removed;
use `/proactive resume` to release it. If a hard STOP is present at startup, wakes arm
only after a successful resume, unless you turned them off or the wake budget refuses another wake.
`/proactive status` shows a hard hold even if wakes are off or never armed. A hard hold
keeps cancelling running turns and is reported once, including after a soft STOP at startup.
A soft STOP at startup still leaves wakes unarmed for that session. A soft STOP, and an
unreadable STOP file when no hard STOP is held, end when the file is removed, and status says
to remove it. Only a held hard STOP names `/proactive resume`. While the hard STOP file is
still there, status and the STOP row say to remove or change it first, then resume; with the
file gone, resume releases the hold, and while the file cannot be read, fix or remove it first.

For framed input, this works only over stdin with `--approval-channel`, not with
`--session-dir`, `--detach` or `--attach`. `chela-tui` keeps answering approvals on by
default for `--proactive` and the interactive proactive flags beside it; only
`--no-answer-approvals` turns it off. With `--unattended`, calls that need approval
are saved as proposals while you are idle. Use `/proposals` to list them and
`/proposals approve <id>` to run one you have reviewed. In `chela-tui`, an approved proposal
shows as working from the moment the command is sent until its reply. While a hard STOP is in force an approval
is refused, nothing runs, and that proposal is used up. An approved command that exits
with an error or is killed reports why it failed, and the proposal is still used up.
This holds in both plain and framed chat.

## Commands

A prompt with the same text as one from the last five minutes is not sent. Plain chat and
the terminal UI say so: change the text to send it again. One that failed at the provider does
not count. Skipped agent mail adds no such row in the terminal UI, except in a replay and with
a chela that reports no input events: there nothing tells whose text it was.

`/retry` can resend the newest typed prompt if it failed at the provider (including
sign-in and credit errors) and had no task of its own. A prompt that was too large is
not resent unchanged: shorten it, run `/compact`, or switch to a
larger-context model with `/model <name>`, then send it again. A provider 413
(`request_too_large`), `prompt is too long` and `input is too long` count as too large; a
rate limit or a `max_tokens` output limit does not. Framed clients can send file attachments
and skills, which are kept on a resend. The terminal UI does not send file attachments.
`/retry` can resume a failed task again after an unsuccessful retry, even when the generated
prompt is identical. A new run of the same goal can be retried independently.
In a framed chat, two separately sent idle steers with the same text each run as a
prompt (agent mail still uses body deduplication). Delivering the same frame ID again does
not run it again.

`/changes` lists the files written by each turn, newest first. `/undo [N] [path ...]`
undoes those changes; `/redo [N] [path ...]` reapplies them. Omit `N` to undo the
newest turn with changes to undo or redo the turn undone most recently. Omit paths
to select the whole turn.
Use double quotes for a path with spaces, for example `/undo 4 "notes for review.md"`.
These commands run between turns. Files that no longer match the recorded state are
left alone, and one conflict does not stop the other files. Undo a later turn's change
to the same file first. Undo does not remove the directories created by a write.
A failed turn shares its number with the next prompt, and `/changes` lists both under that number.

`/diff [N] [path ...]` shows added and removed lines with three lines of context. Omit `N`
for the newest turn with a recorded file, and omit paths for all that turn's files. It uses
the same path quoting as `/undo` and only shows diffs for files that still match the recorded
result. Undone, missing, or changed files are reported without their contents; binary files
show only byte counts. Added and removed line counts and hunks describe redacted text.
The file header also notes lines changed only in masked values when it can identify them,
there is room, and the note does not change how the header is redacted. In a diff with
visible edits, a masked row is only counted if its redacted text (ignoring the line ending)
appears once in each version. The note may be unnumbered or omitted when changes cannot
be counted reliably. Long lines and large replies are clipped.
`/diff` is read-only and does not tell the model what it showed.

Only `write_file` and `edit_file` in the work folder are recorded, not shell or monitor
commands, MCP tools, outside trusted paths, or network effects. Files written by agents
(the `agent` tool) are not covered.
Files over 8 MiB are not undoable. To stay within 64 MiB, older undone changes lose
redo first; only then are older applied turns dropped from undo history. Nothing is
saved across restarts. Do not edit the same files concurrently
with undo or redo: the filesystem does not provide an atomic compare-and-write or
compare-and-delete.

`/compact [instructions]` (chela#844) summarises the conversation on demand. It runs
between turns — a line typed mid-turn is queued until the turn ends — and it ignores the
auto-compaction estimate, so it fires even when the automatic path would decline the
session as under target. Optional instructions (capped at 2,000 characters) are appended
to the summarisation request. `STOP`/Ctrl-C during the summariser cancels it and leaves
the history untouched. `chela-tui` forwards the line unchanged.

`/goal [text|clear]` (chela#888) gives the session one durable goal. `/goal <text>` sets it,
`/goal` shows it and `/goal clear` clears it (so a goal whose text is literally `clear` cannot be
set from the REPL). The model can read and set it with the `get_goal` / `set_goal` tools but
cannot clear it, and cannot reopen a goal that is done or blocked (only the operator can: a line
sent to the model, or `/goal <text>`). With `--proactive`, the `goal_status` tool lets the model
report `continue`, `done` or `blocked` (see `PROJECT.md`). The goal is stored in the session database, is shown to the model on every
request outside the compactable history, and survives compaction, `--resume`, `--continue`
and `--continue <id>` (copied into the new session). It outlives tasks and does not replace
`set_task_goal`. It is capped at 2,000 characters (longer input is rejected, never truncated),
and control characters other than newline and tab, and invisible format characters (bidi,
zero-width including the emoji joiner, soft hyphen, tag characters, line separators), are rejected.
`/goal` is a REPL command only (not `-p`); the goal tools are not available on the
agent-bridge path yet, where `/goal` still works and the goal still reaches the model.
If the stored goal cannot be read when a session is resumed, chela refuses to run turns in that
session (exit code: policy block) rather than continue without the goal, and `/compact` is refused.
Likewise chela exits (policy block) instead of starting a fresh session when `--resume`,
`--continue` or `--continue <id>` names a session whose goal exists or cannot be proved absent. A
fresh session replaces the named one only when there is no such session or it has no goal. A goal-bearing
session still owned by a live process counts: retry after up to 120 s, or start without
`--resume`/`--continue`.
When an interrupted turn has opened a history entry, chela attempts to save the history as it
stands, with an interruption note but no unfinished streamed text. Compaction can fold the
prompt and earlier work into a summary. `--continue <id>` restores the last saved history.
If the kernel stops an attachment turn at its initial interrupt check, it adds no message.
Attachment contents are not stored in the prompt; the saved prompt uses a placeholder.
Resuming a session that recorded a handoff commit (`--continue <id> --result`, or `--continue` /
`--resume`, which resume the directory's latest session) also checks the git HEAD of the
working directory: if HEAD cannot be read there (not a repository, git fails) or names another
commit, chela exits (policy block) naming the commit and the directory. Run it from inside the
repository at that commit, or start a fresh run without `--continue`.

`/bg` (chela#1011) lists the background agents and monitors still running — kind, id,
label and age — or `Background: nothing running`. Monitors of an `agent/` model's policy
bridge are included. On a terminal the pinned status block
also ends with one dim tray row (`⧗ 2 agents (…) · 1 monitor (…) · /bg`) while any are
running; monitor descriptions go through the monitor's secret redactor.

At the end of a tool batch, auto-compaction triggers above 80% of the window, counting the
provider's last measured occupancy plus estimated growth from the new assistant message and
tool results. Growth in text is scaled by the task's token-density ratio; image growth is not.
If only the prediction triggers compaction and even the shortest text cuts would leave the
session over target, chela keeps the text whole and sends the next request anyway.
Compaction sizes the summary with a local `chars/4` estimate, which under-reads dense
content: source code, JSON and non-Latin text. Since chela#844 W3-1, chela keeps a
per-task ratio: the provider's token count for a request divided by the local
estimate of the same request. Before it decides whether the session is under the 60%
target, it divides the target by that ratio. A dense session therefore usually
compacts instead of declining on every step.
- The ratio is clamped to 1.0–4.0, and a skipped sample keeps the previous ratio (1.0
  right after a reset, so no scaling until a sample lands).
- A sample is ignored when the estimate is below 1/8 of the window, because there
  the system prompt and tool specs dominate.
- The ratio resets to 1.0 at each new task and when the context window changes.
- Only direct-API providers measure a ratio. The agent-SDK subprocess path does not (the
  provider counts a different request there); it keeps whatever was last measured.

In the plain chat, `/steer <text>` typed while a turn runs is injected into that turn as ONE user
message at its next step boundary (chela#839) — the model sees a mid-turn
redirect, not a new task. While idle it runs as an ordinary prompt; a steer
that arrives after the turn's last step runs as the next prompt, ahead of
already-queued lines. `STOP`/Ctrl-C still win within one step, and a steer
dropped that way is warned on stderr. `/steering` and `/steerx` are ordinary
lines. A `/steer` line with a control character is refused with a notice that names it (for
example `U+0007`), in the plain chat and the terminal UI. An invisible character before `/steer`, or a zero-width one right after it, is
refused the same way when the line is a `/steer` line once the invisible characters are
taken away. `/steer` is a routing prefix, not an escape: a payload that is itself a
REPL command (e.g. `/steer /exit`) runs as that command whenever the steer is
routed as a prompt — while idle, or after the turn's last step. With
approvals answered on screen, dropped steers are shown in the transcript and
steer text that runs as a prompt is never interpreted as a command. A turn that fails is taken out of
the conversation with the steers it had read: they are shown as dropped too, although the model may
have acted on them, so check before you send one again.

Plain `--interactive` input while a turn runs (chela#876): a line typed mid-turn
is queued — stderr acks it as `chela: queued (N): <first 80 chars>` (the ` (N)`
part is left out when nothing is waiting: `chela: queued: <text>`) — and runs as
the next turn in arrival order. `N` is the number of lines waiting, and it goes
down by one each time a turn takes a line (chela#1011 UX6). In a terminal,
`/queue` lists up to 10 waiting lines in order plus `+N more`; it is never sent
as a prompt. While a turn runs with a pinned task status block, the block shows
one dim hint row: `↵ type to queue · /steer <text> · STOP cancels`, plus
`⧗ N queued` when lines wait. `/queue` is an ordinary line, sent as a prompt,
unless stdin and stderr are both terminals; it is also sent as an ordinary line
whenever input events are on (`CHELA_INPUT_EVENTS=1` with `--output-format stream-json`).
A terminal bracketed paste (mode 2004) is ONE
prompt with its newlines kept, not one prompt per line; a `STOP` line *inside* a
paste is prompt text, not a cancel — only a typed `STOP` line, or a paste whose
entire content is `STOP`, cancels; typed text before a pasted block on one line
is its own prompt, and the paste stays one clean prompt. A paste containing
newlines is never interpreted as a slash command — no matter what its first
line starts with, it reaches the model as the one prompt it is. While the turn
runs the kernel echo is off (ECHO and ECHOCTL both), so the ack line is the
only confirmation and pasted bytes never interleave with the turn's output;
while idle ECHOCTL stays on, so a paste's control bytes echo as inert caret
text rather than raw terminal escapes. A paste whose end has not
arrived yet (no Enter pasted) stays pending in the tty line discipline until the
next Enter — chela never sees or submits it half-done. A paste that ends
at EOF is flushed with a stderr warning, never dropped silently; a paste past
the 1 MiB cap is discarded whole through its end marker, with a stderr warning,
so none of its lines is sent without Enter. Known limit (kernel, not chela): a single line longer
than 4095 bytes is truncated by the tty line discipline before chela sees it —
fixed only by raw mode (future PR-B). `scripts/repro-busy-paste.sh` reproduces
the busy-paste path live (opt in with `CHELA_REPRO=1`; needs tmux, a built
binary and provider credentials — chela ships no stub provider).
FIFO/pipe sessions (`--interactive` with redirected stdin) are unchanged: no
tty, no paste assembly, no echo control.

ภาษาไทย — การป้อนข้อมูลระหว่าง turn ใน plain `--interactive` (chela#876): บรรทัดที่
พิมพ์ระหว่าง turn จะถูกจับคิว (stderr แจ้ง `chela: queued (N): <80 ตัวอักษรแรก>`
โดยจะไม่มีส่วน ` (N)` เมื่อไม่มีบรรทัดรออยู่: `chela: queued: <ข้อความ>`)
แล้วรันเป็น turn ถัดไปตามลำดับที่พิมพ์ โดย `N` คือจำนวนบรรทัดที่รออยู่ และลดลงทีละหนึ่ง
ทุกครั้งที่ turn หยิบบรรทัดไปรัน (chela#1011 UX6); ในเทอร์มินัล `/queue` แสดงบรรทัดที่รอ
สูงสุด 10 บรรทัดตามลำดับ พร้อม `+N more` และไม่ถูกส่งเป็น prompt; ระหว่าง turn ที่มี
status block ของ task ปักอยู่ จะมีแถวคำแนะนำสีจาง `↵ type to queue · /steer <text> · STOP cancels`
และ `⧗ N queued` เมื่อมีบรรทัดรอ; `/queue` เป็นบรรทัดธรรมดาที่ถูกส่งเป็น prompt
เว้นแต่ stdin และ stderr เป็นเทอร์มินัลทั้งคู่ และจะถูกส่งเป็นบรรทัดธรรมดาเสมอเมื่อเปิด
input events (`CHELA_INPUT_EVENTS=1` คู่กับ `--output-format stream-json`) การ paste แบบ bracketed paste (mode 2004)
นับเป็น ONE prompt เดียว คง newline ทั้งหมดไว้ ไม่แตกเป็นหลาย prompt; บรรทัด
`STOP` ที่อยู่*ใน* paste เป็นข้อความ prompt ไม่ใช่คำสั่งยกเลิก — เฉพาะ `STOP` ที่
พิมพ์เดี่ยว ๆ หรือ paste ที่เนื้อหาทั้งหมดเป็น `STOP` เท่านั้นที่ยกเลิก turn;
ข้อความที่พิมพ์นำหน้า paste ในบรรทัดเดียวเป็น prompt ของตัวเอง ส่วน paste ยังเป็น
prompt เดียวสะอาด ๆ; paste ที่มี newline จะไม่ถูกตีความเป็น slash command เด็ดขาด —
ไม่ว่าบรรทัดแรกจะขึ้นต้นด้วยอะไร มันจะถึง model เป็น prompt เดียวเสมอ; ระหว่าง turn เคอร์เนลจะปิด
echo (ทั้ง ECHO และ ECHOCTL) จึงเห็นแค่บรรทัด ack ไม่ใช่
ตัวอักษรดิบซ้อนไปกับ output ของ turn; ตอน idle ECHOCTL ยังเปิดอยู่ จึง echo control byte
เป็น caret text ที่ไม่อันตราย ไม่ใช่ escape ดิบของเทอร์มินัล; paste ที่ยังไม่มี Enter ตามมาจะค้างใน tty
line discipline จนกด Enter ถัดไป chela ไม่เห็นและไม่ส่งครึ่ง ๆ กลาง ๆ; paste ที่ถูกตัดกลาง
คันเพราะ EOF จะถูกส่งต่อพร้อม warning บน stderr ไม่หายเงียบ ๆ; paste ที่เกินลิมิต 1 MiB
จะถูกทิ้งทั้งก้อนจนถึง end marker พร้อม warning บน stderr ไม่มีบรรทัดไหนถูกส่งโดยไม่กด Enter;
ข้อจำกัดของเคอร์เนล: บรรทัดเดียวยาวเกิน 4095 ไบต์จะถูก tty ตัดก่อนถึง chela —
แก้ได้ด้วย raw mode (PR-B ในอนาคต) เท่านั้น; `scripts/repro-busy-paste.sh`
ทดสอบเส้นทางนี้แบบสด (ต้องเปิดด้วย `CHELA_REPRO=1`; ต้องมี tmux, binary ที่ build
แล้ว และ provider credentials — chela ไม่มี stub provider); เซสชัน FIFO/pipe
(`--interactive` ที่ stdin ถูก redirect) ไม่เปลี่ยนแปลง: ไม่มี tty จึงไม่มี paste
assembly และไม่มีการควบคุม echo

## Intent nudge (`CHELA_INTENT_NUDGE`)

Plain `chela --interactive` text sessions ask the model for one short sentence of intent
before a batch of tool calls; `agent/` models, `-p`, stream-json and framed sessions never
get it. `CHELA_INTENT_NUDGE=0` (or `false` / `off` / `no`, any case) turns it off; any other
value keeps it on, with a warning at startup.

## Session display redaction

In session events, a final assistant message, tool result, or paired error text can be
replaced with one redaction marker when ordinary redaction would still show a registered
value or vendor-prefix token split by hidden characters, or when a long run of token characters
with a hidden form touches a redaction marker (rules: `docs/events.md`). The text error line keeps its prefix
and replaces only the message. Streaming previews keep ordinary redaction; use the final message
as the transcript. Session approval text has the same check, but `/tasks` uses the same
approval check as standalone `chela tasks`. Whole-text withholding is off when
`CHELA_SUBAGENT` is set.

## Live agent progress and milestones (`agent_progress`, `milestones`, `CHELA_AGENT_PROGRESS`, `CHELA_MILESTONES`)

In a plain `chela --interactive` text session on a terminal, every running subagent
(foreground, parallel, background or fan-out) gets a dim row under the status block:
`⧗ <name> · <n> tools · <last tool> · <elapsed>`, with ` (bg)` for a background one. With no
task goal set, the rows are pinned on their own while a turn runs and cleared before the
prompt. When a child ends, one line is written above the block: `✓ <name> · <n> tools ·
<time> · $<cost>`, or `✗ … · error|timeout|interrupted`; at the idle prompt it waits for the
next turn. Names and tool names go through the same redaction as `/bg`; tool inputs,
outputs, error text and prompts are never shown. A task's status block also gets a row of
milestone ticks under its header, `✓ PR  ✓ test  ○ lint  ○ CI`, set only from a `bash`
call's own exit status and output: `gh pr create` printing a pull-request URL, `cargo test`
with a `test result: ok. N passed;` line (N > 0) and no failure, `cargo clippy` with a
`Finished` line and no warning or error, and `gh pr checks` whose table shows every check
`pass` or `skipping` with at least one `pass` (exit 0 alone never counts: gh also exits 0 for
cancelled checks, which it prints as `fail`, and for all-skipped runs; help, version,
`--web`, `--required`, JSON and other output-format flags never count). A piped, compound or quoted
command (`cargo test | tail`, `cd x || y && cargo test`) never counts, nor one with a leading
`NAME=value`, a `cd` out of the workspace, `--manifest-path`, cargo `--config` or `-Z…`,
`gh -R`/`--repo`, or clippy lints lowered after `--` (`-A`, `--allow`, `--cap-lints`).
Both are display only: nothing reaches the model, the wire or the events log, and `-p` and
piped output are unchanged. Both are opt-in and off by default, so an unconfigured session is
unchanged, with one deliberate exception: the idle `/compact` report now prints on its own
line instead of being glued to the spinner row. Turn them on with `"agent_progress": true` / `"milestones": true` in
`config.json`, or `CHELA_AGENT_PROGRESS=1` / `CHELA_MILESTONES=1` (the env wins; only
`1/true/0/false` are accepted).

ภาษาไทย — ใน `chela --interactive` แบบ text บนเทอร์มินัล subagent ที่กำลังรันทุกตัว (foreground,
parallel, background หรือ fan-out) จะมีแถวสีจางใต้ status block:
`⧗ <ชื่อ> · <n> tools · <tool ล่าสุด> · <เวลา>` (background มี ` (bg)`) ถ้าไม่มี task goal
แถวเหล่านี้จะปักไว้เองระหว่าง turn และถูกล้างก่อนแสดง prompt เมื่อ child จบ จะมีหนึ่งบรรทัดเหนือ
block: `✓ <ชื่อ> · <n> tools · <เวลา> · $<ค่าใช้จ่าย>` หรือ `✗ … · error|timeout|interrupted`
(ถ้าอยู่ที่ prompt ว่าง บรรทัดจะรอ turn ถัดไป) ชื่อและชื่อ tool ผ่าน redaction เดียวกับ `/bg`
และไม่แสดง input, output, ข้อความ error หรือ prompt ของ tool เลย status block ของ task ยังมีแถว
milestone ใต้ header `✓ PR  ✓ test  ○ lint  ○ CI` ซึ่งตั้งได้จาก exit status และ output ของ
คำสั่ง `bash` นั้นเองเท่านั้น (`gh pr create` ที่พิมพ์ URL ของ pull request, `cargo test` ที่มี
บรรทัด `test result: ok. N passed;` (N > 0) และไม่มี failure, `cargo clippy` ที่มีบรรทัด
`Finished` และไม่มี warning/error, `gh pr checks` ที่ตารางแสดงทุก check เป็น `pass` หรือ
`skipping` และมี `pass` อย่างน้อยหนึ่งตัว (exit 0 อย่างเดียวไม่นับ เพราะ gh exit 0 ด้วยเมื่อ check
ถูก cancel ซึ่งพิมพ์เป็น `fail` และเมื่อ skip ทั้งหมด; help, version, `--web`, `--required`, JSON
และ flag รูปแบบ output อื่นไม่นับ) คำสั่งที่มี pipe, คำสั่งต่อกัน หรือมี quote
(`cargo test | tail`, `cd x || y && cargo test`) ไม่นับ รวมถึงคำสั่งที่ขึ้นต้นด้วย `NAME=value`,
`cd` ออกนอก workspace, `--manifest-path`, cargo `--config` หรือ `-Z…`, `gh -R`/`--repo`
หรือ clippy ที่ลดระดับ lint หลัง `--` (`-A`, `--allow`, `--cap-lints`) ทั้งสองอย่างเป็นการแสดงผล
อย่างเดียว ไม่ส่งถึง model, wire หรือ events log และ output ของ `-p` หรือแบบ pipe ไม่เปลี่ยน
ทั้งสองเป็น opt-in ปิดเป็นค่าเริ่มต้น (session ที่ไม่ได้ตั้งค่าจึงเหมือนเดิม ยกเว้นจุดเดียวที่ตั้งใจ:
รายงาน `/compact` ตอน idle พิมพ์บนบรรทัดของตัวเองแทนที่จะต่อท้ายแถว spinner) เปิดได้ด้วย
`"agent_progress": true` / `"milestones": true` ใน `config.json` หรือ
`CHELA_AGENT_PROGRESS=1` / `CHELA_MILESTONES=1` (env ชนะ รับเฉพาะ
`1/true/0/false`)
