# chela — Lean, Learning Agent Harness (Design Doc)

**Author:** PSak (Knowledge Analyst & System Architect)
**Date:** 2026-07-24
**Status:** R3 **APPROVED** by devlead-codex (2026-07-24) — pending นุด: Q2 confirm (vendor-pin) + provider ToS posture; then repo scaffold + benchmark draft
**Decision owner:** นุด
**Related repos:** `thclaws`, `claw-code`, `soul-orchestra`, `multi-agents`, `tinyagi` (reference), `hermes-agent` (reference)

---

## 1. Vision

Build our own agent harness — **chela** — to replace Claude Code / Codex CLI as the runtime
for pool agents. Leaner than thclaws (full binary ≤ 25K LOC vs thclaws' 177K LOC / 253 files),
smarter than Claude Code by moving intelligence that currently lives in CLAUDE.md prose
(guardrails, checkpointing, verify-before-done, memory recall) into kernel code.

**Name:** `chela` 🦞 — (1) zoology: the pincer claw of a lobster/crab — fits the
thclaws / claw-code / openclaw family; (2) Sanskrit: "disciple, learner" — fits the
built-in learning loop. GitHub collision check done 2026-07-24: clean in the
agent/harness space (carapace and clawkernel rejected due to collisions).

- **Repo:** `gobikom/chela` → `~/repos/agents/chela`
- **Binary:** `chela`
- **Tagline:** *chela — the lean, learning agent harness*

## 2. Problem Statement

1. **Vendor dependence:** pool agents run on Claude Code / Codex CLI — closed harnesses
   we cannot extend, instrument, or fix.
2. **thclaws is not lean:** 253 files / ~177K LOC single crate, GUI + Media Studio +
   Telegram + LINE + SSO + multi-tenant built in. dev-thclaws stalls on multi-step tasks
   (2 stalls observed 2026-07-23, fell back to dev-claude).
3. **Discipline drift:** ~half of PSak's CLAUDE.md hard rules exist because the harness
   lacks mechanisms (segment-checkpoint, verify-before-done, never-push-main, budget caps).
   Prompt rules drift; kernel code does not. 4+ months of retro evidence.
4. **Cost:** subscription-billing routing (Claude sub / Codex sub / GLM) exists only in
   thclaws; Claude Code locks to one provider.

## 3. Architecture — 5 Layers

```
┌─ Channels/Ingress ─── openclaw gateway (existing — DO NOT rebuild)
├─ Orchestration ────── soul-orchestra + multi-agents pool (existing;
│                        optional upgrade: tinyagi SQLite queue pattern)
├─ Harness kernel ───── NEW: chela (this doc)
├─ Providers ────────── extracted from thclaws (subscription auth = crown jewel)
└─ Learning loop ────── Oracle/Soul MCP + hermes-style auto-skill-creation
```

chela replaces exactly one box. Everything above it keeps its existing contract.

## 4. Kernel Design (Rust workspace)

```
chela/
├── crates/
│   ├── kernel/      # agentic loop + task state machine
│   ├── providers/   # trait + adapters: claude-sub, codex-sub, glm (from thclaws)
│   ├── tools/       # read/edit/write/bash/grep/glob/fetch/spawn/skill — 6-10 built-ins
│   ├── context/     # compaction + session store + prompt-cache discipline
│   ├── policy/      # permission + guardrail engine (thclaws confine.rs, slimmed)
│   ├── transport/   # stream-json stdio + line-REPL
│   └── rpc/         # script-RPC tool server (hermes pattern)
└── bin/chela        # single static binary
```

**Lean law (enforceable — codex R2 issue 1):** counted scope = **everything compiled
into the `chela` binary** (all workspace crates), excluding `tests/`, `benches/`,
generated code, and vendored snapshots (tracked separately under `vendor/`). A "kernel
only" budget is gameable by shifting bloat into sibling crates — so the budget is
per-crate + total, enforced in CI via tokei with an explicit crate allowlist (a new
crate = a PR that must amend the allowlist, which is itself a review gate):

| Crate | Budget |
|---|---|
| kernel | 6K |
| tools | 4K |
| providers | 4K |
| context | 3.5K |
| policy | 2.5K |
| transport | 1.5K |
| rpc | 1.5K |
| chela (bin) | 0.5K |
| **binary total** | **≤ 25K LOC** (budgets sum 23.5K → 1.5K headroom) |

**MCP-only list (MUST NOT be in-binary, ever):** memory (Oracle/Soul), code
intelligence (ck/LSP), channels (Telegram/LINE/Discord), web search/fetch beyond
a minimal HTTP GET tool, media generation, browser automation, SSO/multi-tenant,
dashboards. If a PR adds any of these in-binary it is rejected regardless of LOC.

### 4.1 Stack

| Layer | Choice | Why |
|---|---|---|
| Kernel | Rust (cargo workspace, small crates) | reuse claw-code + thclaws Rust directly; static binary; low footprint for many agents on one VPS |
| State/session | SQLite (embedded) | session, task state, cost per agent in one file; no DB server |
| Transport | stream-json over stdio | same contract as `claude -p --output-format stream-json` — multi-agents engine already parses it |
| Extensions | MCP (stdio/HTTP) | Oracle, Soul, ck connect as clients; features stay out of the binary |
| Script-RPC | Python user scripts ↔ Rust RPC server | collapse multi-step pipelines into one turn (hermes pattern) |
| Skills | Markdown + frontmatter, agentskills.io standard | 33 PRP skills + soul-skills port without a new format |

### 4.2 Smarter — 5 kernel mechanics Claude Code lacks

These are CLAUDE.md prose rules promoted to code. Each one retires a hard rule.

1. **Task state machine first-class.** goal / plan / ACs / verify live as structured
   kernel state, not transcript. Compaction can be lossy — state survives by design.
   *Retires: segment-checkpoint / segment-orient rule family.*
2. **Policy engine intercepts tool calls.** never-push-main, safe-merge-only, budget
   caps enforced in the tool layer (3-tier classification from multi-agents moves here).
   *Retires: discipline-drift class of incidents.*
3. **Verify-before-done in the loop.** kernel refuses "done" until the verify phase
   (tests / AC checks) passes. *Retires: "declared done without verification" incidents.*
4. **Memory as a loop phase.** Oracle/Soul auto-connect; recall-before-act is a
   mechanic, not an instruction. Plus hermes-style closed learning loop: auto skill
   creation after complex tasks, skills self-improve, FTS5 search over own sessions.
5. **Model routing per step.** mechanical steps → cheap model (GLM — glm-5.3 current, glm-5.2 the tier precedent), reasoning steps →
   strong model; kernel decides, subscription-aware.

Plus kernel-level context discipline: tool-output truncation, file-read dedup
(RTK logic embedded), append-only stable prefix for prompt-cache hits.

### 4.3 Policy override & audit model (codex R2 issue 6)

Kernel-enforced policies can block legitimate recovery — so every policy has an
explicit override + audit contract, not silent hard-blocking:

- **Every decision logged:** JSONL audit stream per session — timestamp, policy id,
  tool call, verdict (allow/block/override), actor, reason. Mirrored to syslog for
  blocks and overrides (same pattern as safe-merge bypass logging today).
- **Fail mode declared per policy class:** destructive-action policies
  (never-push-main, delete, deploy) = **fail-closed**; advisory policies (style,
  cost warnings) = **fail-open with logged warning**.
- **Override hierarchy:** (a) agent self-override — never, for fail-closed policies;
  (b) config-signed override — a committed config entry with `reason=` field
  (flaky-checks.conf pattern: uncommitted edits rejected); (c) human override —
  นุด-issued token/flag for one-shot bypass, audited. never-push-main, budget caps,
  and safe-merge gates are class (c) only.
- **Recovery path documented per policy:** each fail-closed policy ships with "what
  the agent should do when blocked" (e.g. budget cap hit → checkpoint state + handoff,
  not silent death).

**Credential-command refusal (chela#403, L1).** `CredentialCommandPolicy` is always on: it sits
in `policy_base_chain` right after git-safety, so it holds under `--policy allow-all`,
`headless` and the approval channel, on the direct path and the agent/ bridge, for `bash` and
`monitor_start`. It reads the command the way bash does (quotes, `$(..)`, backticks, `sh -c`,
`eval`, heredocs, wrappers such as `env` and `timeout`, leading assignments) and refuses a
command that would run a credential printer with the soft deny `credential-command.<class>`:
`gh-token` (`gh auth token`, `gh auth status -t`), `git-credential` (`git credential fill`,
`git credential-* get`), `credential-file` (`~/.git-credentials`, `.../gh/hosts.yml`,
`.secrets/`, `/proc/*/environ`), `env-dump` (bare `env`, `printenv`, `set`, `export`,
`declare -p`, `ps e`) and `unparsable`. The layer fails closed: a command that does not lex
completely (unterminated quote or substitution, nesting past 4, over 64 KiB, an unterminated
heredoc) or a script piped into a shell that cannot be read ahead of time (`curl .. | sh`) is
refused as `unparsable` whatever it holds; a literal piped or here-doc'd into a shell
(`echo env | sh`) is lexed with every class. Launchers (`sudo`, `timeout`, `xargs`, `ssh`,
`find -exec`, `watch`, ...) are walked for the command they run. `credential-file` fires for
readers and unknown commands, not for the verbs in one table that only name a path (`rm`,
`mkdir`, `ls`, `test`, `git add`, ...) unless what they print reaches a reader. Verbs that print
or resolve a name (`echo`, `printf`, `mv`, `ln`, `cd`, `which`, `readlink`) read it. One shape is
allowed as a whole command: a `;`/`&&` sequence of `echo`/`printf` of bare relative names into
a file named `.gitignore` and `git add`/`rm`/`check-ignore` (`echo .git-credentials >> .gitignore
&& git add .gitignore`). Options of `sudo`, `timeout`, `nice`, `env`, `xargs` and `parallel`
are parsed from a table: a value is never the command, an option outside the table refuses any
credential path after it, `--` ends the options before the operands (`timeout -- 5 cmd`), and
`xargs -a FILE` / `parallel :::: FILE` read FILE; `parallel`'s words are never housekeeping.
The floor is main's policy as of chela#435, kept as a frozen copy (`credential_cmd_legacy.rs`):
what it refuses stays refused, except the `.gitignore` shape, so this policy is only stricter. Paths
come from one table: `gh/hosts.yml` and `/proc/*/environ` count only when anchored (`~`,
`$HOME`, `$VAR/hosts.yml`, absolute), `REV:path` counts (`git show HEAD:.git-credentials`), and
the directories `.config/gh`, `.secrets` and `/proc/<pid>` count under a recursive reader
(`grep -r`, `find` with a reader). A name reaches a reader through any chain of pipes, groups
and `while read` loop bodies (`find ~ -name .git-credentials | sort | xargs cat`).
A human lifts one class with `CHELA_POLICY_OVERRIDE=credential-command.<class>`; the
model cannot. The `policy_evaluated` event for such a refusal carries the class and the summary
`[omitted: credential-command]`, never the command. This is a speed bump for accidents like
agent-devops#1567, not a boundary: interpreter payloads, variable indirection and script files
are out of scope (output redaction is chela#404, the ping-reply guard is soul-skills#476).

*Purpose and limits of this check (owner decision 2026-12-28, chela#435).* It stops a model from
printing a stored credential by accident or by the direct routes above, and says what to do
instead. It reads the text of one command before it runs, so it is not a security boundary: the
OS sandbox is the main barrier, and a credential that must stay unreadable has to be kept out of
the session's reach there. Text that reaches a reader or a shell by an indirect route (temporary
files, functions, aliases, process substitution, earlier commands and the like) is out of scope.
Such a route is a documented limit, not a defect of this check, and is not closed one at a time.
Known limits of the direct routes: of `xargs` and `parallel`, a replace string behind another
launcher, `parallel`'s long or computed replacement strings and its header, table and separator
options, a source of `parallel` that is standard input next to sources on the command line, a
source that holds only blanks, two counts together, a list several commands write in a group, and
a NUL that a `printf` format writes as digits. In the other direction, some long but honest
commands stay refused: what they cost to read is over the work budget (a list of tens of kilobytes
for a replace string in a shell script, or a command with hundreds of options behind `xcrun` or
another launcher, sooner when a word holds `IFS`), or a launcher has more than 64 options of its
own. So does a command with a word right before a redirection that shells may read differently: two
or more digits, a digit before `&>`, and any word in braces (`{name}`, but also a brace list such as
`{a,b}`). Some arithmetic in `((..))` that compares a number of two or more digits is refused with
them. Only `exec`, the end of a group or loop, and a redirection with no command may have such a
word. And so does a command where a backslash at a line end splits a redirection operator or the
start of a substitution, where an operator stands right before a process substitution, or where `<<`
stands in arithmetic outside `$((..))`, in a subscript or in `${..}`.

*Forms that shells read differently (chela#545).* The command is read more than once, and any
reading may refuse. In the last one the words that a brace expansion makes are the words of the
command, a word made only of expansions may be empty and so may be gone between a launcher and its
command, and the end of a `$(..)` is looked for past a `)` inside `${..}`, also in double quotes.
The far search skips heredoc text when it can match the end word. Only a far end later than the
near end counts; otherwise this reading uses the near end, as on main. Text read as a script is
checked as code.
A substitution that starts with a subshell is read as commands too. A path to the shell's own input,
as its script or its start file, is a script on stdin; it never takes the place of another check of
that shell. Brace words, ranges and the search for the end are paid for from the work budget,
including blank heredoc lines. Hitting the work or nesting limit in the far search refuses the
command instead of falling back.
The cost to honest commands: a command substitution in braces (or syntax that looks like one) can
be refused, as can a substitution whose later end exposes text that the checker cannot read.
A heredoc can still be refused when a body line starts with the end word followed by a closing
parenthesis and the body also contains an unclosed expansion. Other families include an ambiguous
carriage return in a heredoc end word or closing line, a word whose braces make more
than 4096 words (a range of over 1024 numbers counts as two), a script path ending in an exact
`fd` component and a nonzero descriptor number when the input text is unknown, a script named by
a pattern when unknown text is piped to it, and a launcher with a variable before a word that
would be refused as the command itself. Known quoted heredoc data can also be refused as shell
code when the script operand looks like a pattern that could name the shell's own input. A variable
in any other place is still not followed.

### 4.4 Display-only invariants (BUX-4, chela#567 #759)

- **MILESTONE-PROVENANCE.** A milestone (`PR`, `test`, `lint`, `CI`) is set only by the
  executor, from the tool it dispatched (`bash`), its typed command
  (`BashCommandInput.command`, one program after `cd <relative-path> &&` prefixes and one
  trailing ` 2>&1`; no pipe, list, redirect, substitution, quote or glob anywhere; no
  leading `NAME=value`, no `cd` that can leave the workspace (absolute, `~`, `-`, `..`), no
  `--manifest-path`, cargo `--config`/`-Z…`, `gh -R`/`--repo`, or lint level lowered after
  `--` (`-A`, `--allow`, `--cap-lints`); info and output-format flags never count), its
  typed exit status (`ResultStatus`), and fixed evidence lines in the complete pre-budget
  stdout/stderr (CSI and OSC/DCS strings and other control characters stripped; cargo's
  exact summary/`Finished` lines, and gh's non-TTY `pr checks` table with every row `pass`
  or `skipping` and at least one `pass`, as positive evidence).
  Nothing the model says, and no other tool's output, can set one. Milestones never reach
  the model, the wire or the events log; they are display only.
- **AGENT-PROGRESS-DISPLAY-ONLY.** The live agent rows read the child's events log
  (`Progress`, a full fold: tool-call count and last tool name) and the `Start`/`End`
  lifecycle (`Background::child_start` / `child_end`, one site in `run_parsed_if` for
  foreground, parallel, background and fan-out), and write only to the renderer. They never
  add to the parent's messages, never offer a wake, and never change a tool result. Shown:
  the agent name and the last tool name (both through `display_label(.., Some(secrets))`),
  the count, the elapsed time, the fixed end status (`ok|error|timeout|interrupted`) and the
  cost as a number. Never shown: tool inputs, outputs, error text or prompts. Interactive TTY
  only; `-p` and piped runs are byte-identical.
- **No-task agent block.** With no task goal, the agent rows are pinned on their own only
  while a turn runs, and cleared before the prompt's rule; a finish line written at the idle
  prompt waits for the next turn. Every row fits its width or is dropped; a count, a mark and
  ` (bg)` are never cut.
- **Opt-in.** Both switches (`milestones`, `agent_progress`) default off: an unconfigured
  session is identical to main, with one intentional exception: the idle `/compact` report
  now prints on its own line instead of being glued to the spinner row. **No raw stderr while agent rows are pinned:** with the
  display installed, every subagent stderr diagnostic is queued in the renderer's note inbox
  and written above the pinned block (a busy renderer keeps it queued for its next refresh,
  write or turn boundary); raw stderr only when the renderer is gone. The first display-hook
  panic queues one warning and turns the agent rows off for the session. With the display
  off, diagnostics are raw stderr as on main (a task block can then be pinned, as on main).

## 5. CLI Scope (explicit — per นุด 2026-07-24, "เผื่อลืม")

Three tiers. Tiers 1-2 are core scope; tier 3 is IN SCOPE but deferred — it must not
be dropped from the roadmap.

| Tier | What | Scope |
|---|---|---|
| 1. Headless CLI | `chela -p "task" --output-format stream-json` — one-shot | ✅ v0 — the product itself |
| 2. Persistent REPL (plain) | long-lived session in tmux, stdin input, streamed output — pool injects via tmux paste-buffer | ✅ v1 — REQUIRED for pool parity |
| 3. Rich TUI | human-facing interactive terminal (autocomplete, highlight, spinners) | 📌 v4 — committed, deferred. Separate client over the same stream-json transport; reuse thclaws REPL/GUI + claw-code `TUI-ENHANCEMENT-PLAN.md` (14K, exists) |

Rationale for deferring tier 3: first users are pool dev agents (headless + REPL only);
human interactive sessions stay on Claude Code until the final migration phase, so a TUI
built early has no users. Because transport is stream-json from day one, the TUI is an
add-on client, not a kernel change.

### Machine-readable service status

Each `--json` status command prints one JSON object followed by a newline.

- `chela models [--model <id>] [--fallback <id[,id]>] [--json]` lists the
  configured model, explicit fallback candidates (repeatable), and registry alias
  targets without starting a session. JSON has `providers`, grouped by provider;
  each group contains `provider` and `models` rows with `model` and `active`.
  `registry` is `ok`, `missing`, or `invalid`.
- `chela auth status [--json]` checks local sign-in state: chela itself makes no
  network call and changes no store (the `claude_code` row below runs the `claude`
  CLI, which is outside chela's control and may contact its service or refresh its
  own login, and can take up to its 5 s limit). JSON has `providers` rows with `provider`, `signed_in`
  (`true`, `false`, or `null` for an unreadable credential), and `source`
  (`oauth`, `oauth_expired`, `device_auth`, `device_auth_expired`, `env`, `none`,
  or `unknown`). Claude subscription OAuth is reported under `anthropic`.
  The last row, `claude_code` (chela#574), is Claude Code's own login: chela runs
  `claude auth status --json` (the `CLAUDE_BIN` binary, else `claude` on `PATH`; the
  environment of an `agent/` spawn; 5 s limit) and keeps only its `loggedIn`
  boolean. `source` is `claude_cli` when it answered; otherwise `signed_in` is
  `null` and `source` is `claude_missing`, `claude_timeout`, `claude_error` (a
  non-zero exit with anything but `loggedIn: false`, or a read failure) or
  `claude_unparsable`. Nothing else it prints (account, e-mail, organisation,
  plan, tokens) is read into chela's output, logs or stores, and its stdout and
  stderr are never echoed.
  Empty API-key variables count as unset here; the legacy `/model --list` tags
  are unchanged (including GLM's treatment of an empty key as set).
- `chela logout <claude|codex|grok> [--json]` (chela#50) removes chela's own stored login
  for one provider: the codex or grok device-auth profile (cleared under the same profile
  lock the writers take) or the `oauth` key of chela's credentials file. `claude` also
  accepts `anthropic` and `claude-sub`. It never touches Claude Code's credential file or an
  environment variable, so the provider can still be signed in afterwards. A running session
  keeps its in-memory token until it exits; its refresh save writes only while the store still
  holds the login it refreshed, so it never recreates a cleared login. Every write to a
  credential store (login, refresh, logout) takes the store's lock; logout fails closed: a lock
  that cannot be taken is `store_locked` (retryable: a stale lock from a crashed process is taken
  over after about 30 s), and no save ever writes without the lock (a busy lock skips a refresh
  save, which keeps its in-memory token, and fails a login save), a symlinked store file or directory is
  `store_unsafe` (exit 10, nothing deleted, no path printed). A `null` or empty `oauth` value
  is `already_signed_out`; an unparseable credentials file is refused, never rewritten. `--json` prints one document, never a token, a
  store path or an error text: `{"schema":1,"provider","result","signed_in","source"}` where
  `result` is `signed_out` or `already_signed_out` (exit 0) and `signed_in`/`source` are the
  `auth status` values after the clear; or `{"schema":1,"provider","result":"failed",
  "code":"store_clear_failed"}` (exit 10). An API-key provider or unknown name exits 2 with
  `{"schema":1,"result":"failed","code":"unsupported_provider"}`. Text mode prints one line
  such as `codex: signed out`.
- `chela login <codex|grok> --json` (chela#50 part B) prints NDJSON on stdout, one object per
  line, flushed per line, every object `{"schema":1,"event",...}`: `device_code` (`provider`,
  `user_code`, `verification_uri`: the only provider text printed). The `user_code` is checked
  against an allowlist, not cleaned: ASCII letters, digits and `-`, 1 to 32 characters, else the
  login is refused as `provider_response_invalid`. The URL is printed in its parsed, ASCII
  (punycode) form, at most 200 characters, `https` only, on the issuer's registrable domain (`openai.com`
  for codex, `x.ai` for grok: the domain itself or a subdomain) on the default port, no userinfo in any form and no backslash,
  else it is refused as `provider_response_invalid` and never printed), `waiting`, `authorized`
  (the sign-in was approved; written before the store is touched, so a closed stdout at that
  write stops the flow with nothing stored; once `authorized` was written the credential is
  stored even if stdout closes afterwards, and then only the `login_complete` write fails, exit
  1), then exactly one terminal event, `login_complete` or `login_failed` (`code`, `retryable`;
  `provider` is omitted for an unknown name). Codes: `device_code_request_failed`,
  `provider_response_invalid`, `exchange_failed`, `network_error` (the final token exchange could not reach the issuer: a connect, timeout or request failure; connect and timeout errors while polling keep retrying until the deadline and end as `timed_out`, and a response body that does not decode is `exchange_failed`), `timed_out` (all exit 3), `store_locked`,
  `store_unsafe`, `store_write_failed`, `internal_error` (exit 10), `unsupported_provider`
  (exit 2: API-key providers have no stored login). A
  response body, device code, token or path is never printed, and nothing is stored before the
  exchange succeeds; the save takes the store's lock, and a busy lock is retried (four more tries,
  one second apart) before `store_locked`. In JSON mode the queued warn-once diagnostics (such
  as the slow Grok version lookup) are dropped, so stdout holds only event lines and stderr
  none of them. Text mode (no `--json`) is unchanged. No `expires_in` yet. A GUI
  must treat end of output with no terminal event as cancelled (signal) or crashed, i.e. failed.
  `store_locked` and `store_write_failed` arrive after the one-time approval, so `retryable`
  means a full new sign-in, not a retry of the save.
- Readers of any `login --json` stream must ignore an event type or a field they do not know,
  so a new event can be added without breaking a client. Only `login_complete` and
  `login_failed` end the stream.
- `chela login claude --json` (aliases `anthropic`, `claude-sub`, and bare `chela login --json`;
  chela#50 part C) is the browser and loopback login, so there is no `device_code`. The stream is
  `browser` (`provider` `anthropic`, `opened` true: chela opened the page), or `browser` with
  `opened` false and `authorize_url` (the browser could not be opened, so the person must open
  the URL by hand; it holds a one-time `state`, so a GUI must not log it; it is `https`, on the
  Anthropic authorize host, normalised, control characters dropped, at most 2048 bytes; the host
  pin is applied here, where a URL is emitted, so a configured issuer off that host works when
  chela opens the browser and fails with `config_invalid` and no URL when it cannot), then
  `authorized` (the code was exchanged, written before the store is touched, so a closed stdout
  stops the login with nothing stored), then exactly one `login_complete` or `login_failed`.
  The listener is bound before the browser is opened. Codes: `config_invalid` (the config does
  not load, its `oauth.authorize_url` holds a hidden, control or format character or edge
  whitespace, which is refused before the listener binds, or the URL to emit is off the
  Anthropic host; exit 10), `authorization_denied`, `exchange_failed`, `timed_out` (exit 3),
  `callback_unavailable` (the loopback listener could not bind; exit 10, retryable),
  `store_write_failed` (exit 10), `internal_error` (exit 10), `cancelled` (exit 8: the flow was
  stopped from inside). A callback error text, an exchange response body, an authorization
  code or a store path is never printed. The existing non-secret stderr diagnostics stay on
  stderr (claude only; the device-code logins drop theirs). Text mode is byte-identical: `run_login` is `run_login_with` with an observer that
  prints the same lines.
- `chela usage --json` returns `providers`; `chela usage grok --json` returns just
  the Grok row. Rows include `provider` and `status`: `unsupported`, `signed_out`,
  `error` (with `error_kind`: `auth`, `network`, or `parse`), or `ok` (with Grok
  credit figures including `period`, `credit_percent`, `products`, and
  `prepaid_cents`). Grok usage can refresh and save an existing sign-in, as the text
  command does. No usage request is made when signed out. All-provider usage exits
  zero when it writes JSON; Grok-only usage retains the text command's exit codes.
- Stream JSON `process_start` includes an optional `provider` giving the short
  provider label for the starting model. Readers must accept older events without it.

### 5.1 MCP connector management (chela#1333)

- `chela mcp list --json` returns one `{"servers":[...]}` object. Rows are sorted by
  configured name and contain `name`, `valid`, `transport`, `target`, `enabled`,
  `auth_token` (a boolean), `env_keys`, `invalid_env_keys`, and `timeout_secs`.
  Invalid names and invalid targets are `null`. HTTP targets are origins; stdio targets
  are command basenames matching `[A-Za-z0-9._+-]{1,64}`. Environment keys must match
  `[A-Za-z_][A-Za-z0-9_]{0,63}`; other keys are counted, not shown. Text `list` shows
  the argument count instead of the argument contents.
- `chela mcp list --json --show-paths` (opt-in, JSON only; `--show-paths` alone or
  repeated is a usage error) adds `command` to each stdio row: the command string as
  stored in `config.json`, for local clients such as a GUI details page. Url rows get no
  `command`, and arguments, environment values, token data and headers are never added.
  The default output and the text `list` are unchanged and keep the public-labels rule;
  the flag is an explicit exception because a command path can reveal a home directory
  or an install location, so do not paste its output into shared logs.
- `chela mcp add NAME --command COMMAND --env-file FILE` imports `KEY=VALUE` lines
  without putting values in argv. Blank and comment lines are ignored, duplicate or
  invalid keys are rejected, and values may contain `=`. No env values are echoed.
- `chela mcp enable|disable NAME [--json]` updates `autoload`, which controls loading
  in future sessions. An already-matching setting does not rewrite config or create a backup.
  JSON reports `name`, `enabled`, and `changed`.
- `chela mcp test NAME [--json]` connects and discovers tools without invoking any.
  Disabled connectors can be tested. JSON reports `name`, `status`, `tool_count`, and
  `elapsed_ms`. Status is one of `ok`, `not_found`, `invalid_config`, `spawn_failed`,
  `timeout`, `protocol_error`, `io_error`, or `signal_setup_failed` (the signal watch for
  the connector sweep could not start, so no server was started); `tool_count` is null on
  failure. A SIGTERM, SIGINT or SIGHUP sweeps the connector's process group and exits
  128 + signal.
  The connect budget defaults to 10 seconds and is capped at 30 seconds. Exit codes
  are 0 for OK, 1 for a failed probe, and 2 for usage errors.

The CLI does not serialize secret fields or forward raw probe diagnostics. A
well-shaped public label that happens to equal a secret stored elsewhere is out of
scope. Testing a stdio connector executes the configured command; only test connectors
whose configuration and executable you trust.

## 6. Steal Map (survey 2026-07-24)

| Source | Take | Leave |
|---|---|---|
| **claw-code** (instructkr, clean-room Claude Code rewrite) | Rust crates `tools/` + `runtime/conversation.rs` as kernel skeleton; **plus `runtime/oauth.rs` + `api/client.rs` Bearer path + the OAuth bootstrap block in `rusty-claude-cli/src/main.rs` — this is where v0 claude-sub auth comes from (F1)**; **PARITY.md as the feature checklist** (tool registry surface, StreamingToolExecutor / toolExecution / toolHooks / toolOrchestration split); known gaps (plugins absent, hooks parsed-not-executed) = pre-known backlog | Python stubs (architecture reference only); `runtime/config.rs` (Claude-Code settings hierarchy — rewritten fresh); the 3.9K-LOC CLI `main.rs` beyond the OAuth block |
| **thclaws** | ~~providers + subscription auth (codex_auth, claude-sub, GLM), compaction.rs, confine.rs, hooks.rs — extract as crates~~ → **CORRECTED per F1: nothing in v0.** v1 pins recorded in vendor/MANIFEST.md: compaction.rs (1111), confine.rs (1068), hooks.rs (740) | GUI, Media Studio, Telegram/LINE, SSO, multi-tenant, filmscript — 80% of the 177K LOC; **and `providers/agent_sdk.rs` — never vendored (F1)** |

**F1 correction (2026-07-25, ratified devlead-codex at plan R1, verified against both
pinned SHAs).** The row above originally named thclaws as the claude-sub source. That was
wrong: thclaws' "claude-sub" (`providers/agent_sdk.rs`, 688 LOC) **spawns Claude Code as a
subprocess** (`claude --output-format stream-json …`). Vendoring it would make chela depend
on Claude Code and render the same-model parity benchmark circular, so it is never
vendored. thclaws' `providers/anthropic.rs` (1377 LOC) is API-key SSE — the §10 fallback,
not the primary path. claw-code ships native claude-sub OAuth (generic PKCE + token store +
refresh in `runtime/oauth.rs`, `AuthCredentials::BearerToken` in `api/client.rs`, and the
Anthropic OAuth bootstrap at `rusty-claude-cli/src/main.rs:452`), so v0 takes it from
there. Net effect: **thclaws contributes nothing to v0.**

**Provider selection (v1, chela#103 M4).** The paragraph above is where v0's claude-sub OAuth
came from, and it is now history rather than a description of what runs. A turn is routed by
exactly four rules, in order:

1. model prefix `agent/` → Claude Code subprocess (agent-sdk), which is where subscription auth
   still legitimately lives, because the operator asked for it by naming the model;
2. `ANTHROPIC_API_KEY` set → direct HTTP, `x-api-key`;
3. `ANTHROPIC_AUTH_TOKEN` set → direct HTTP, `Authorization: Bearer`;
4. otherwise → `MissingApiKey`, exit 3.

**No stored credential is consulted** — not chela's own `$CHELA_HOME/credentials.json`, and not
Claude Code's `~/.claude/.credentials.json`. Before M4 both were, in that order, and because a
machine that has never run `chela login` has no `~/.chela`, the *second* one is what an
unconfigured run actually reached: chela authenticated as the human's Claude Code subscription
and spent their quota, announcing it as a single stderr line under an exit code that said
nothing about it. Reading another application's credential store as an implicit default is a
billing decision taken on the operator's behalf; an environment variable is one they made.
`ANTHROPIC_AUTH_TOKEN` survives for that reason and no other.

`chela login` still exists and still writes a credential, which v1 does not read (chela#91
tracks the wider cleanup). It is documented that way in `--help` rather than removed: M4 was
not asked to delete it, and a command that says what it does is fine where one that silently
achieves nothing is not.
| **hermes-agent** (219K★, Python) | concepts only: closed learning loop (auto-skill creation, self-improving skills, FTS5 session search), script-RPC tools (zero-context-cost pipelines), terminal-backend abstraction trait (local/Docker/SSH/Modal/Daytona), agentskills.io compatibility | all code (Python) |
| **tinyagi** (TS) | SQLite message queue pattern: atomic + retry + dead-letter, concurrent-across-agents / sequential-per-agent — note for future pool upgrade | all code; orchestration overlaps soul-orchestra |
| **openclaw gateway** | nothing to build — it stays as the channel layer; chela never touches channels | — |

## 7. Agent Runtime Interface (pool contract)

A proactive one-shot requires `--proactive-max-wall <duration>` and accepts
`-p -` for stdin. STOP exits 8; max-wall exits 9. The deadline covers prompt
input, startup, the turn and finalization. Cooperative exit records `process_end`.
If the process is still blocked 35 seconds after the deadline, the watchdog
takes the exit lock, tries for up to 100 ms to write a stderr diagnostic, runs the
exit sweep, then exits 9, or with the outcome that was already decided (8 for STOP).
Before SIGTERM or SIGKILL, chela normally freezes each tracked process group
(stdio MCP servers, bash and agent trees) with SIGSTOP so a shell cannot start
its next statement when its child dies. SIGTERM is followed by SIGCONT so TERM
traps can run.
On Linux and macOS, if the leader is already exiting but not yet a zombie, the
SIGTERM path skips the freeze or cuts its wait short to avoid an orphaned-group
SIGHUP. The leader can still start exiting between the check and SIGSTOP.
SIGKILL still freezes surviving members even if the leader is exiting or gone:
SIGHUP does not change the intent to kill the whole group. SIGKILL needs no
SIGCONT on success; on failure chela tries SIGCONT if SIGSTOP succeeded.

Each freeze polls for up to 50 ms per group; scheduling or an in-flight probe
can run past that limit. A sweep shares a 200 ms budget for freeze waits across
all groups and signal passes, including SIGKILL during liveness checks. Time
spent outside a freeze wait, including grace and sweep liveness polls, does not
count against the budget. Once the budget is used, chela still sends SIGSTOP and
the terminating signal without waiting for the group to stop.
If chela cannot inspect the member list, it waits only one short poll interval.
The 2 s sweep grace includes the SIGTERM pass. The shared 250 ms fast-exit window
starts before the first request to a surviving Chela sub-agent. The sweep kills
ordinary groups before retrying busy sub-agents, without holding the registry lock
while it polls. The refused-group and post-kill polls can each take up to
300 ms. These are sweep windows (up to 2.85 s), not a bound on total time to exit:
spawn registration, scheduling, in-flight probes and exit reporting can add time.
The 35-second mark lets the watchdog act; it is not the time of the sweep or the exit.
Only tracked groups are swept. On Unix, once a `bash` call returns and its leader
has been reaped, background processes that closed the call's output can keep running.
Chela cannot safely signal the old group number after that: the OS may reuse it.
Children that leave their group (`setsid`) are not covered. `kill -9` of chela
itself during a freeze can leave the group stopped until someone resumes or kills
it. A dropped stdio MCP client uses the same TERM then KILL sequence, blocking
its dropping thread for the 2 s grace and up to another 50 ms of stop polling
before SIGKILL.
Once armed, the one-shot body, including building its output emitter, runs inside
one panic boundary. A panic that unwinds out of it before finalization claims the
terminal resolves to exit 10 (`task_error`), or to an outcome latched earlier. The
boundary prints a sanitized `[panic]` line to stderr best effort, then finishes
once through the emitter the body used. If building that emitter panicked, it uses
plain stdout (stream-json) or stderr only (text), with no event log. `process_end`
is attempted, not guaranteed: if its sink fails the exit is 10
(`terminal_write_failed` or `delivery_failed`) without it, and the forced exit
above skips it. Not covered: a panic after finalization has claimed the terminal
outside its own guards, and a panic that aborts instead of unwinding. The wire
schema is unchanged: `process_end` carries only the stable `reason`, no detail
field, and no `error` event is added. The detail goes to stderr only; in text mode
it is also appended to the stderr `process_end` line when the panic decides the exit.

One trait so the pool can run `claude | codex | thclaws | chela` per agent via config:

```
start(agent_id, model, workdir, env) -> session_id     # cwd/env propagated at start
send(session_id, prompt) -> stream<event>
interrupt(session_id)                                   # cancel current turn, keep session
compact(session_id) -> {tokens_before, tokens_after}
status(session_id) -> {state, context_pct, cost_usd, turns, last_event_ts}
stop(session_id) -> exit_code
resume(session_id) -> session                           # reattach from SQLite store
```

**Lifecycle semantics (codex R2 issue 2):**

- **session_id** is persistent — backed by the SQLite session store; `resume` reattaches
  after process restart. The tmux persistent REPL (CLI tier 2) is the SAME session
  object over the stdin transport — one session model, two transports.
- **State definitions:** `idle` = awaiting input, no turn in flight; `busy` = turn in
  flight, events streaming; `stuck` = busy AND no event emitted for `stall_timeout`
  (default 600s) — kernel self-reports stuck via heartbeat, pool doesn't have to infer
  from pane-scraping.
- **Instruction files (chela#1192 K6, chela#1322):** by default chela joins instruction layers
  in this order, from least to most specific (later text takes precedence on conflicts):
  1. `claude`: `~/.claude/CLAUDE.md` (or `$CLAUDE_CONFIG_HOME/CLAUDE.md`).
  2. `codex`: `$CODEX_HOME/AGENTS.md` if `CODEX_HOME` is absolute; otherwise `~/.codex/AGENTS.md`.
  3. `chela`: `$CHELA_HOME/instructions.md`.
  4. `folder`: folder instruction files, from ancestors down to the cwd.

  Each instruction file is limited to 64,000 characters, and all instruction files
  together to 80,000 characters. A file that is cut or dropped by either limit is
  reported on stderr.

  The Codex and chela global files must be regular files, not symlinks. Unreadable or
  invalid UTF-8 files in these two layers are skipped with a one-line stderr warning.
  The existing size limits apply: Claude and folder files get their legacy share of the
  budget before Codex and chela use what remains. Budget allocation does not change the
  display order. Identical normalized text is kept once, preferring Claude and folder files
  over the two new globals. To skip an individual global layer,
  set `instructions.load_claude`, `instructions.load_codex`, or `instructions.load_chela`
  to `false` in `config.json`, for example `{"instructions":{"load_codex":false}}`.
  All three default to `true`; these switches do not affect folder files.

  `--no-user-instructions` (or `CHELA_NO_USER_INSTRUCTIONS` set to `1` or `true`, any case)
  skips all global layers and the parent walk: only cwd files and the git status snapshot
  remain. Subagent children inherit the env variable, not the flag; `--orchestrate` /
  `--supervise` children get the flag. An `agent/` model runs Claude Code, which reads its
  own instruction files: the flag does not reach it. `--self-test` reads cwd files only,
  with no global layers and no git status snapshot.
- **Event schema (stream-json, one JSON object per line):** `turn_start`, `thinking`,
  `tool_call {id, name, input}`, `tool_progress {id, chunk}` (chela#386, opt-in, see below), `tool_result {id, output, is_error, status?}` (chela#394: `status` is the call's structured
  outcome, so a client need not parse `output`: `{code}` with `code` one of `ok`,
  `exit` (adds `exit`, the integer exit code), `signal` (adds `signal`, the integer),
  `timeout`, `interrupted`, `blocked` (a policy engine refused the call) or `error`; fixed
  words and integers only, never output text, and absent when nothing is known. `exit` and
  `timeout` come from a bash result, `error` also covers an incomplete capture and any other
  failed call, and a sandbox refusal is `error`, not `blocked`),
  `policy_block {policy_id, reason}`, `policy_evaluated {tool_name, verdict:
  allow|deny|deny_terminal, policy_id, reason?, input_summary?}` (one per tool-call policy
  outcome; `policy_id` is the deciding engine's id, e.g. `chain`, `allow-all` or `headless`),
  `approval_request {action, tier}`, `approval_cancelled {id, reason:
  interrupted|timeout|no_human}` (chela#1192), `message
  {text}`, `compact {before, after}`, `heartbeat {ts, context_pct}`, `turn_end
  {stop_reason, cost_usd, context_exhausted, usage}`, `error {code, fatal, message, kind?,
  retryable?}`,
  `provider_usage {iteration, model, side_call, input_tokens, output_tokens,
  cache_creation_input_tokens, cache_read_input_tokens, usage_missing}`, `task_start {model}`,
  `task_end {cost_usd, usage}`, `process_end {total_cost_usd, usage}`,
  `budget_raised {from, to}` (`--proactive-raise-limits`; each a limit object
  `{max_wakes, max_spawns, max_forks, max_usd?, max_tokens?}` with an absent cap omitted,
  chela#1074), `budget_unsaved {reason, pending}` (a budget ledger write failed; once per
  unsaved condition, `reason` scrubbed and one line; `pending` true: the stored spend may
  still be behind, false: a later write caught it up; the write is retried at the next
  charge or turn end, a lost session owner never, chela#1338), `skill_loaded {name}` (a framed `prompt.skill` was resolved; emitted before the turn's `turn_start`, chela#65), `session_note {kind, path, errno}` (kinds include `identity_record_failed`, and
  `session_store_unavailable` when the session store at `path` cannot be opened; `errno` is
  the OS error, 0 when the failure is not an OS error; chela#1074). Non-fatal `error`
  events (`fatal: false`) are diagnostics: e.g. `bash_unavailable`, `provider_warning`,
  `memory_*`, and the kernel notes `goal_nudge` / `unplanned_edit_warning` (chela#1192 K4).
  Every `error` event's `code` and `message` are credential-pattern redacted and made one
  control/bidi-free line before any sink (chela#1295). A turn-failure `error` also carries
  `kind` (the exit-outcome code: `turn_failed`, `provider_auth`, `policy_capability_denied`,
  `context_exhausted`, a budget or credit code, or `model_unavailable` from a typed provider
  signal only: Anthropic 404 `not_found_error`, an error `code` of `model_not_found`, z.ai
  code `1211`; chela#1309) and `retryable`; both are absent elsewhere (chela#1299).
  - **`plan` event (chela#34, schema 1).** The agent's plan as a full snapshot, for a client
    that shows a step checklist: `{type: "plan", schema, revision, task, turn, steps:
    [{id, title, status}], truncated?, replay?}`. Fields: `schema` is the wire version (`1`;
    a client ignores fields it does not know, so later versions add fields only);
    `revision` is a number that only rises within one process (it starts again at 1 in a
    new process, also on `--continue`), bumped on every change of the steps, the
    truncation flag or the task, and never on a replay (a client replaces its copy and
    ignores a lower revision); `task` is the `task_start.task_number` the plan belongs to,
    or `null` when no `task_start` has been seen. No `plan` precedes the first `task_start`
    (every mode, `--session-dir` included, emits one per prompt before its first
    `turn_start`; chela#417), so `task` is set; a plan restored by `--continue` or a retry
    is held and emitted just before the first `turn_start`, so it carries the number of
    the task that is starting. In `--session-dir` (attach) mode the task number is per session, not per prompt: a
    `task_start` is emitted once per prompt that reaches a turn (right before its first
    `turn_start`; a duplicate or refused prompt emits none) and is not paired with a
    `task_end`. A client keys a prompt's plan by `(task, revision)` and treats a new
    `task_start` as a new prompt; the latest `revision` wins. Where `task` is set it is
    the ownership key: the latest `plan` is kept after its task ends, so a `plan`
    whose `task` is older than the current task is history, not the current plan; `turn` is
    the `turn_start.turn` iteration current when that snapshot was emitted, and a replay
    repeats it unchanged (there is no user-turn counter on the wire); `steps[].id` is `s1`, `s2`, ... by position;
    `steps[].title` is one plain line (control and bidi characters removed, credential
    shapes and registered secret values masked first, then cut to 120 characters, or
    `Step N` when nothing is left); `steps[].status` is exactly one of `pending`,
    `in_progress`, `done`, `failed`, `skipped`; `truncated: true` when the plan had more than
    20 steps (the first 20 are sent); `replay: true` on a re-emission. Emitted in stream-json
    mode only, with no flag. **Source (this version):** the task state of `set_task_goal`
    (the plan strings), `report_phase` (`step` k, 1-based: steps before k are `done`, step
    k is `in_progress`, later ones `pending`; with no step every step is `pending`) and
    task phase `done` (every step `done`). **Statuses are inferred from the task phase in this
    version:** the model never reports a step as `failed` or `skipped`, and ids are positional,
    so a new `set_task_goal` that reorders steps renumbers them. **Turn end:** before every
    `turn_end` (the emitter does it, so each emit site is covered) any `pending` or
    `in_progress` step is closed with a new revision, `skipped` when `stop_reason` is `done`,
    `assistant_stopped` or `duplicate_skipped`, otherwise `failed` (`error`, `interrupted`,
    `panic`, `done_failure`, `context_exhausted`); no `pending` or `in_progress` step is left
    at a `turn_end`, and nothing more is emitted after a `turn_end` until the next
    `turn_start` (a task-state change that lands after the close, such as the delegation
    callback, is not shown, so closed steps are never re-opened). **Verification:** a
    verification that fails after the model reported the `done` phase puts the task phase
    back to `executing`; the plan is re-emitted for that through the observer hook
    `on_task_phase_reopened`, which only the stream observer implements. With a log file in
    text mode the `plan` events also go to the log; stdout is unchanged.
    **Replay:** an accepted `attach_hello` is answered by `attach_changed` and then by the
    latest snapshot unchanged (same `revision`) with `replay: true`. A client that
    reconnects with `--attach --from-seq n` past the original event still gets it this way;
    the attach client itself does not synthesize one.
    **`tool_call.step_id` (chela#34, additive).** A `tool_call` carries `step_id`, the `id`
    of the step of the latest `plan` that is `in_progress` when the call is emitted (the
    first one in plan order when several are); the key is absent when no plan was emitted
    yet, no step is in progress, or the turn has closed its plan. The emitter sets it, so
    every `tool_call` of a session is covered. It is the step as the stream last showed it:
    a `report_phase` call that moves the plan on is itself attributed to the step it
    leaves. A client groups a `tool_call` and its `tool_result` (same `id`) under that step.
    **`plan_step_status` event (chela#34 Design B, additive).** When the model reports a
    step through `plan_step` (plan mode, `--approval-channel`), the status is explicit, not
    inferred: `{type: "plan_step_status", schema, revision, task, turn, id, status,
    source: "reported"}`. It follows the `plan` snapshot that carries the change and has
    that snapshot's `revision`; `id` and `status` are the step as in `steps`; `source` is
    `reported` (the only value so far). The report is matched to a step of the snapshot by
    title: the title the model gave the step in `plan_proposed`, equal to the title on the
    wire, and the title must be unique in the proposal and in the snapshot: a repeated title
    names no one step, so the report is refused and the status stays inferred. A `plan_progress` that
    names a step with no such title, another plan than the latest proposal, a plan-level
    end, or a status other than `started` (`in_progress`), `done`, `failed` or
    `retry_requested` (`pending`) changes nothing here. Nothing is emitted when the step
    already has that status or the plan is closed. The snapshot, the `plan_step_status` and
    then the `plan_progress` that caused them are written in that order. An explicit
    `done`, `failed` or `skipped` holds against later inferred snapshots; an explicit
    `pending` or `in_progress` yields to an inferred `done`; a report is dropped when the
    step's id or title changes, when a `task_start` or a new `plan_proposed` begins, and
    (when it is `pending` or `in_progress`) at the turn-end close. Statuses the model never reports stay inferred. A client
    that ignores `plan_step_status` still gets every status from the `plan` snapshot.
    **`task` in `--session-dir` mode:** `task` is `null` when no `task_start` has been seen
    for the plan. `--session-dir` mode emitted none before chela#417; it now emits one per
    prompt that reaches a turn (above), so the gap is closed in this version, but a client
    must still accept `task: null` (an older chela, or a plan before any `task_start`).
    Fixtures: `crates/chela-transport/tests/golden/plan_events.jsonl` (one session; the test
    `fixture_matches_the_emitter` pins it byte for byte) and
    `crates/chela-transport/tests/golden/plan_step_events.jsonl` (`step_id`, a reported
    step; pinned by `step_fixture_matches_the_emitter`). `bench/validate_stream.py` checks
    both.
  - **`process_start` discovery metadata (chela#1392, chela#1322).** `skill_count` still
    counts all discovered filesystem skills, including names omitted from `skills`.
    `skills` is an array of `{name, source, description}` in `/skills` order, restricted to names matching
    `^[a-z0-9][a-z0-9:_-]{0,63}$`. Sources are `project_commands` for flat or namespaced
    `.claude/commands` and `project_skills` for `.claude/skills/*/SKILL.md`. Built-ins are
    neither listed nor counted; `/skills` itself is unchanged and may show rejected names.
    `instructions` is an array of `{kind, loaded, file_count}`, with optional
    `deduplicated: true` when at least one file in that layer was suppressed as a duplicate.
    `file_count` counts only files that contributed text, including partially truncated files;
    `loaded` is true exactly when this count is positive. An absent, refused, unreadable, or
    wholly budget-omitted file does not count. When any file contributes text, is deduplicated,
    or could not be read in the Codex or chela global layer, the array reports all four kinds
    (`claude`, `codex`, `chela`, `folder`) in prompt order.
    Each array is omitted when empty. Neither array includes file paths or file contents.
    The pre-existing `cwd` field is unchanged.
  - **`process_start` session facts (chela#466, chela#480).** All additive; a reader that does
    not know a key ignores it. Each `skills` entry gains `description`: the first line of the
    skill's description, as `/skills` shows it (this replaces the earlier rule that the event
    carries no skill description).
    `agents` is an array of `{name, description, source}` for
    the definitions the `agent` tool can start, sorted by name: `source` is `built-in`, `user`
    (a file in the user's `.claude/agents`) or `project` (any other file). The array is absent
    when the `agent` tool is not offered (an `agent/` model, `--tools`, `--self-test`), and at
    most 200 agents are listed. A name, of an agent or a skill, is listed only when it matches
    `^[A-Za-z0-9][A-Za-z0-9:._-]{0,63}$` (skills keep their narrower rule above), has no run of
    more than 16 letters and digits, and redaction leaves it unchanged; any other name is left
    out whole, never shown in part. The rule fails closed, so some harmless names are not
    listed (one with a word of 17 or more characters, or a word redaction treats as
    sensitive); the skill or agent itself still works, and `skill_count` still counts it.
    A description is the author's own first line, redacted by pattern like other one-line
    event text (the whole line) and then cut at 200 characters (a marker the cut left open is
    dropped); it is
    omitted when empty. So text the author wrote, a path they typed included, can appear. What
    is never sent is the definition file's path and its body.
    `policy` is the base policy engine the run resolved, `headless` or `allow-all`: with no
    `--policy` that is `headless` when a credential was found and `allow-all` when none was,
    so it can differ from the arguments. `confinement_active` is the boolean the policy
    engine is given: true only when a `read-only` or `workspace-write` preset is in force, the
    host can confine the filesystem, and no credential or secret path lies inside the
    workspace; `false` is written. `false` means the policy engine treats the run as
    unconfined; it is not a statement that a write outside the work folder will succeed.
    `sandbox` (chela#465, omitted when none) is the preset the executor runs commands under:
    `--sandbox`, else `sandbox.preset`, else the terminal-chat default; `sandbox_default: true`
    (omitted when false) marks the default: a plain terminal chat or marked terminal client
    with credentials, or a framed approval chat with `CHELA_TERMINAL_CHAT=1` even without them.
    An explicit preset, policy, gh token file, tmux socket or unattended mode suppresses it.
    A plain chat drops a failed or downgraded default; an approval chat keeps it.
    Sub-agents inherit the effective preset; `/orchestrate` passes the default to in-process
    workers unless the line chooses a sandbox or disables commands.
    `bash` (chela#510: `off` | `confined` | `unconfined`, omitted when not known) reports
    `off` for a failed preset or a policy refusal, and otherwise reports OS confinement;
    a hook, a tier or an approval prompt can still
    refuse or ask. `commands` (chela#609, omitted when empty) lists the names a `command` frame
    may carry in this session. Without the channel, `--allow-chat-commands` lists only
    `compact`, `goal`, `bg` and `bg_stop`. `steer: true` is present when the framed session accepts signed
    steers (with `--approval-channel` or `--allow-chat-commands`), and omitted otherwise.
    `steer_outcomes: true` accompanies it and advertises reply-only steering and receipts.
    `bash_override: true` (omitted when false) says a policy override, the
    committed file or `CHELA_POLICY_OVERRIDE`, names the rule that turns commands off when
    credentials are available and no sandbox is active (without credentials there is no such
    rule and the override changes nothing). It matters when `policy` is `headless` and
    `confinement_active` is `false`: commands can then run unconfined, but other rules can
    still refuse a call, such as calls that need approval, calls made while the session is
    unattended, and calls after the expiry date of an override file entry. With
    `confinement_active: true` commands are confined regardless, and with `policy: allow-all`
    there is no deny to lift. The reason and the source of the override are not sent. All three are taken from the state the run uses, never measured again for the
    event, and are the same at the three places the event is written. A framed session whose
    runtime never came up writes `process_start` without `agents`, `policy`,
    `confinement_active` and `bash_override`: for the first three absent means "not known",
    and a reader falls back to what it knows itself.
  - **(chela#1013) Plain-REPL input queue, opt-in.** With `CHELA_INPUT_EVENTS=1` and
    `--output-format stream-json`, plain `--interactive` adds `process_start.input_events:
    true` and two events that carry no text: `input_received {input_seq, disposition, waiting}`,
    one per stdin line the reader routes (`disposition`: `queue` | `steer_as_prompt` |
    `stop` | `steer` | `steer_rejected`), and `input_taken {input_seq, source, kind, waiting}`,
    one per line the REPL takes, written before the `task_start` it causes (`source`:
    `user` | `steer`, `wake` reserved; `kind`: `turn` | `command` | `skip` | `quit`).
    `input_seq` counts lines from 1 per process (the envelope `seq` is the emitter's; 0 means
    no known seq and is not expected). `waiting` is the number of lines queued for the REPL
    after the event, so a client can draw the queue from the latest value. Only queued lines
    (`queue`, `steer_as_prompt`) count in `waiting` and are taken one by one. A `stop` or
    refused steer is never taken. An accepted `steer` is taken only when the turn ends before
    applying it: the unapplied steers run together as the next prompt, taken once with
    `source: steer` and the `input_seq` of the first of them; steers applied mid-turn, or
    dropped because the turn was stopped, are never taken. `kind: command` can still start a
    task (`/retry`). A `--proactive` wake turn is not an input line: it emits no `input_taken`
    and does not change `waiting`; it is identified by `task_start.wake_source`. Wakes never
    replace a typed `/retry` target. Plain
    `--interactive` emits these events only with the flag and stream-json. With
    `--approval-channel` and `CHELA_INPUT_EVENTS=1`, framed sessions also advertise
    `process_start.input_events: true` and report queued work as described below.
    Framed steer receipts do not need the environment flag.
    A steer applied mid-turn gets no `input_taken`, unless a rollback made it a later prompt;
    a framed one gets `steer_applied`.
    These events are written under the stdin reader's lock, so a client must keep draining
    stdout: one that stops reading also stops chela reading stdin, a typed `STOP` included
    (SIGINT still works). chela-tui turns them on for its child and reads stdout on its own
    thread (`crates/chela-tui/src/queue.rs`). Queued work is echoed once, when taken;
    framed steers and controls keep their submit-time rows. The strip follows chela's
    `waiting`. Plain input names lines dropped by a resync; framed input keeps matching
    lines by number even if the count differs. Esc or a first ctrl+c while busy
    sends `STOP`, a second ctrl+c within 2 s quits, alt+enter sends a one-line draft as
    `/steer`, and lines still queued when chela exits are listed as not run. Without
    `process_start.input_events` (an older chela) the TUI echoes at submit as before.
    QUEUE-EXIT: in plain input, each written line leaves by one exit whose row names it:
    E1 echo; E2 chela exit,
    E3 quit, E8 TUI error or panic `not run (<reason>)`, printed escaped on stderr after the
    terminal is restored; E4 `not echoed`; E5 the disposition note (a steer's only exit); E6
    `not run (<kind>)`; E7 malformed receipt `unconfirmed`; E9 drained: lines chela wrote
    before the TUI exited are applied before exit (quit or error), so none is dropped unread.
    BUX-3 #1351: a line echoed the old way while no `process_start` has come (the start wait
    timed out) keeps its text; E2, E3 and E8 list it first as `not run (<reason>)`. A late
    start with input events pairs those lines by number in framed chat, or by write order
    in plain chat, never echoing them again; a start
    without input events forgets them, since which of them ran is unknown. While the start
    wait runs, the strip says `⧗ waiting for chela to start… (N)` for the lines sent so far.
    Rows wait in three places: the reader channel `rx`, the pending list and the queue. Rows
    leave the pending list only after they are drawn, so a failed draw repeats them on stderr
    (at-least-once). A process
    ended without unwinding (SIGKILL, SIGTERM or SIGHUP at default disposition, abort) is not
    an exit: nothing is printed.
    SECRET-FREE DISPLAY (chela#1142, BUX-3): in text mode a `bash`, `read_file` or `mcp__*`
    result shows up to 3 preview rows (`│     <line>`, then `+K lines`). Preview text comes only
    from the executor, which holds the tool's complete pre-budget output (`RenderedOutput.source`,
    moved there when the budget cut it) and its typed provenance (the tool name it dispatched).
    The executor builds the preview in this order: redact for display over the whole source
    (JSON-escaped spellings of a known value included, and the separator- and
    zero-width-deleted form of the JSON-unescaped view; a known value also with its line
    breaks deleted, so an escaped `\n`, `\u000a` or `\r\n` inside it is masked), make each line control/bidi-free,
    redact each line again on its shown form and on its separator- and zero-width-deleted
    form, redact the shown lines joined once more (so a value spanning a respelled line
    break is found), and only then select lines. The renderer cuts to width and never splits a
    `[REDACTED…]` marker. When the complete source is not known (a `bash` capture cut by its
    cap or a read error, or a source over 1 MiB) it shows `(details unavailable)`. Status labels
    come from the typed `bash` fields with fixed wording (`✗ exit N`, `✗ signal N`,
    `✗ interrupted`, `! output limit`, `! read error`, `! reap failed`, `! status unknown`);
    nothing is parsed from the result text, and the model's `is_error` and the wire are
    unchanged. A failed `bash` shows stderr first; hidden in a collapsed run it counts as an
    error and, after the run closed, gets `a collapsed call failed ✗ exit N "<first line>"`.
    An unknown outcome hidden in a run counts as `N unknown` with `!` on the run summary
    (after the error count when both occur), and after the run closed gets its own
    `a collapsed call ! output limit` line. With both kinds each count keeps its own mark
    (`1 error ✗, 1 unknown !`). The run summary fits the width: the call summary is cut
    first, then whole words go (`, no change`; the size and time; `calls`; then
    `1 error`/`1 unknown` become `1 ✗`/`1 !`), then the `├─ <tool>: +N more` head is cut,
    the tool name first. From 21 columns up a mark or a count is never cut; below that the
    row keeps only the counts and marks, cut at the width, so no row is wider than the
    terminal. A late line narrower than its head keeps only its `✗`/`!` label.
    Any other tool, a cache stub, an error, a batched or skill call and the bridge path carry
    no display and render exactly as before. Contract: `ToolExecutor::take_display` drains the
    display of the call `execute`/`execute_call` just ran (reset at every call); the kernel
    sends it as `TurnObserver::on_tool_display(id, display)` right before `on_tool_result(id)`,
    for a directly dispatched call only. An observer that wraps another must forward it;
    `TextObserver` keys displays by id and drops them at every turn start.
  - **(chela#758) Usage.** One `provider_usage` line per provider response, with the
    provider's own counts, or none and `usage_missing: true` when it sent no usage block.
    `usage` on `turn_end`/`task_end`/`process_end` sums those lines (`calls`,
    `usage_missing_calls`, and `unpriced_calls` for counted calls a model without pricing
    left out of every cost). Each call is priced at the model its `provider_usage` line
    names (chela#868; a line naming none is unpriced — see Counting rules), with that model's own tiers
    (chela#788: Haiku 5.5's long-prompt rate, version-parsed Opus tiers, dotted ids). A
    turn's `cost_usd` sums its calls' costs; task and process costs sum their turns' costs.
    So every cost in the log is recomputable from the `provider_usage` lines in the same log.
  - **Paid API budgets.** See [Paid API budget](PAID-BUDGET.md) for host and task caps,
    shadow rollout, and `chela usage budget`.
  - **(chela#869) Unknown cost is never $0.** `cost_usd` on `turn_end`/`task_end` and
    `total_cost_usd` on `process_end` are absent when the close made calls and none could
    be priced (every counted call unpriced, or no call carried usage); a close with no call
    at all costs a present `0.0`. A present cost covers priced calls only: when its `usage`
    has `unpriced_calls` or `usage_missing_calls` > 0 it is partial, rendered `$X + n/a`
    (absent: `n/a`) by the bin, `chela logs` and the TUI. The worker result's `cost`
    (chela#880) reports the same task figure, `usd: null` when unknown, with the same two
    counters. The kernel keeps the same per-call figure for the session store (chela#884):
    an archived task's `cost_usd` is NULL when unknown, beside its `calls`,
    `unpriced_calls` and `usage_missing_calls`, and the session row keeps the running spend
    so a resumed session continues from it (chela#870) — a session saved before that
    records none, and its restored calls stay unknown.
  - **(chela#868/#869 R1) Counting rules.** A call with no model is unpriced everywhere
    (bin ledger and kernel `Spend`) — this supersedes the plan's "model-less call priced at
    the turn's model" rule; production always wraps the client in `FallbackApiClient`, whose
    active model is always named. **(chela#1003) The serving model.** A call is tagged and
    priced at the model its own response names whenever it names one; the requested (active)
    model is the fallback only. On the Anthropic HTTP path that is `message_start.message.model`
    (the non-streaming retry: the body's `model`), on the OpenAI chat-completions path the
    first chunk's `model`. A response naming the requested id (ASCII case and a `[1m]` suffix
    aside) or its dated snapshot (`<requested>-YYYYMMDD` or `-YYYY-MM-DD`, the id an alias
    resolves to) is the requested model and keeps its tag and its registry price; any other
    name is another model, recorded as the turn's one call at that name (a failed attempt
    whose stream named one is recorded at it too). The name is provider text, used as a
    pricing key and a tag only: characters outside the model-id set are replaced and the
    length is capped, and a name that matches no price is unpriced (never $0, never the
    requested model's price). The ChatGPT/Codex Responses path is not tagged: a
    `chatgpt-codex/` call is unpriced by rule, and a bare response id would lose that prefix.
    A provider attempt that fails counts as a call once its
    stream has opened (HTTP 200, events begun); a connect failure or an HTTP error status
    does not. An attempt that opened and then failed (mid-stream error, truncation retried
    without streaming, a fallback hop) counts with its usage only when Anthropic sent a
    `message_delta` (the billed output) before the failure; with `message_start` alone, or
    on OpenAI/Codex (mid-stream errors carry none), it counts as `usage_missing`, so the
    close is never an exact cost of a partial count. An interrupt counts once the request
    was issued — on every client, even before the stream opened, since chela cannot tell
    whether the provider already billed it — as `usage_missing` (or with the Anthropic
    usage above); a request dropped because the turn was already interrupted does not
    count. The non-streaming retry of a truncated Anthropic stream is a request of its own and
    follows the same rule: once issued, a mid-body failure or an interrupt counts it as
    `usage_missing`; an HTTP error status or a connect error does not (so a truncated stream
    whose retry gets HTTP 400 is one call, `usage_missing`, for the opened stream alone).
    The `agent/` subprocess follows the same rule: once the turn's user message was sent, a
    failure or an interrupt is one `usage_missing` call, including one with no frame at all
    (the 300 s stream timeout, EOF with a non-zero exit, a stdout read error). Not counted: a
    spawn or initialize failure or an interrupt before the user message was sent (like a
    connect error), and an `error` frame, a `result` frame with `is_error`, or a `<synthetic>`
    `assistant` frame (the CLI's own API-error message) when no real model output (a
    non-`<synthetic>` `assistant` frame, or a stream event of a real call) arrived at all in
    the turn, the SDK's equivalent of an HTTP error status. This is decided when the turn
    fails, not when the frame arrives: a `<synthetic>` frame followed by real output and then a
    failure is a failed turn. An `is_error` result always ends the turn as an error carrying
    its `result` text (else its `errors`, joined, else its subtype), never an answer; after
    real model output it is a failed turn. A turn that ends in an error (rejected or failed)
    drops the subprocess session; the next turn respawns it. A `<synthetic>` frame (an
    `assistant` frame or a streamed `message_start`) is never model output — only a stream
    event of a real call is — so a failing turn whose only model frames are `<synthetic>` is
    rejected (0 calls, Err), whether it ends in an `is_error` result, a non-zero exit or a
    clean EOF (there the error names the synthetic message's text — every text block and
    streamed delta, sanitized and bounded — and is an auth failure if any of it reads as one);
    a `<synthetic>` streamed message neither abandons its stream's open call nor
    passes it its later events (they join no call until the next real `message_start`); its
    usage is never the turn's usage or occupancy. Control, MCP, system and hook frames alone do
    not change the outcome. Within an `agent/` turn each model call is its own counted call:
    `assistant` frames are grouped by `message.id` (streamed partials of one message are one
    call; its readings — `message_start`, `assistant`, `message_delta` — merge field by field
    as the HTTP path merges them, a later non-zero field replacing and a zero never erasing;
    `<synthetic>` CLI frames are skipped), and each call is priced at the model its frame
    names, falling back to the active model only when it names none, with its own per-call
    usage. A call whose frames carry no usage is `usage_missing`; explicit zeros are observed
    usage and stay priced. A call is priced only if some reading of it reported its input side
    (`input_tokens` or a cache field present, an explicit 0 included — a measurement; a reading
    with any field present (not `null`) whose value does not parse as a token count — negative,
    non-numeric, beyond `u32`, in an input, cache or output field — is no measurement, and the
    call stays `usage_missing` from then on, so no earlier reading stands in for it — one
    arriving after the call's final usage too, though it replaces no count; an
    explicit `null` is an absent field): an `assistant` reading with no input side, for a call
    none reported one for, is `usage_missing`, never priced on an absent input side. A
    `stream_event` `message_start` opens its call with no usage (its usage is a placeholder) at
    its model; only a `message_start` that names a model fixes it, and neither a later frame
    nor a second `message_start` of that message replaces it; a `message_delta` usage is the
    call's final usage, merged onto `message_start`'s input side as the HTTP path merges them,
    so the call is real and priced at its `message_start` model, and a later `assistant` frame
    of that message never replaces it. An earlier `assistant` reading (all-zero, or
    output-only) never hides `message_start`'s input side. With no input side reported the
    delta leaves the call `usage_missing` and is not final: a later complete `assistant` frame
    of the message still gives its usage. A call's usage is final once a `message_delta` gave
    it, or an `assistant` frame with its own `stop_reason` (or one arriving after the call
    completed — the complete message). A `message_stop` or a `message_delta` stop reason
    completes the call, but a stop with no usage of its own leaves a partial reading non-final.
    A call's stream is its frames' `parent_tool_use_id` (CLI 2.1.317 sends `null` on every
    `stream_event`, one main-thread stream); a `message_delta`/`message_stop` carries no
    message id and belongs to its stream's current call, tracked by position, so an id-less
    `message_start` is tracked too, and takes the id of its stream's next `assistant` frame
    naming an unknown one (one call) while it is still open (neither completed nor with final
    usage); else that frame is a call of its own. A second `message_start` on a stream whose
    current call produced output but neither completed nor got a `message_delta` usage abandons
    that call: it is a counted `usage_missing` call; one that only started stays a ghost (a
    retry before output) — dropped only if the turn ends in a successful `result`: on a failed
    turn or a clean EOF it stays a counted `usage_missing` call. An answered turn drops only a
    call that only started (`message_start` followed by nothing: no content block, no
    `message_delta`, no stop, no `assistant` frame — no usage-missing ghost); a call with
    streamed content but no `message_delta` is kept, priced from its `assistant` reading when
    one reported its input side, else `usage_missing`. A failed turn keeps a started call too.
    A result-only call is at the ghosts' model when they name exactly one; when they name
    several it has no model and is `usage_missing`. **(chela#1003)** When the `result` of
    such a turn carries `modelUsage`, its keys (`<synthetic>` aside) name the serving models
    and take precedence over the ghosts: one key is the call's model, priced at the `result`
    total under the rules below; several keys, each entry with its own readable counts
    (`inputTokens`, `outputTokens`, `cacheReadInputTokens`, `cacheCreationInputTokens`, an
    input side reported, no unreadable field), are one call per model, each with its own
    usage at its own rate, so the turn costs their sum and an unpriced model leaves it
    partial; if any entry lacks whole counts the split is unknown and the turn is one
    `usage_missing` call with no model. `costUSD` in an entry is never used. As for the
    total, this holds only on the subprocess's first `result`. A turn that ends at a clean EOF with no
    `result` keeps its started calls, and each stream's last call, unless its usage is final,
    is `usage_missing` as on a failed turn. The ghost, `message_delta` and `message_stop`
    handling applies only when the SDK sends `stream_event` frames. The `result` frame's usage
    cannot say which call served it, so a turn with any (non-`<synthetic>`) model call never
    uses it for pricing or for creating calls — no remainder, no cost-tail call. A turn with no
    model call at all is one call at the `result` total only on the subprocess's first
    `result`, and only if that total reports its input side with no unreadable field (else it
    is one `usage_missing` call, and no context occupancy either — an input of 0 would silence
    compaction; an `assistant` frame's usage is occupancy by the same test): on a reused
    subprocess the SDK does not say whether a later total is
    session-cumulative or per-turn, so a later turn with no model call is one `usage_missing`
    call (never a delta against an earlier total, never an exact $0). A failed turn counts each
    call it saw this way, each at its own model. A call whose usage is final keeps it; each
    stream's last call (keyed by `parent_tool_use_id`) whose usage is not final when the turn
    broke is `usage_missing`, even if a usage-less stop completed it (its usage may be a
    partial reading). An earlier call of a stream was followed by another on it, so it had
    completed and keeps its usage — including an `assistant`-only call (no `message_start`)
    followed by a stream on the same stream key; with no call seen it is one `usage_missing`
    call. Anthropic usage taken from `message_start` alone (no `message_delta`) is a
    placeholder, never final, on any path: the client emits no `AssistantEvent::Usage` for it,
    so the call is `usage_missing` (a `Usage` event is final usage by the client contract). A
    Codex `response.completed` whose `usage` is absent, `null` or has no `input_tokens` /
    `output_tokens` (including one with only `total_tokens` or only detail sub-objects) emits
    no `Usage` either (OpenAI likewise: a `null` usage is none, and an object without token
    counts does not parse), so the call is `usage_missing`, not zero tokens — as is one with a
    present count that is no `u32` token count (negative, beyond `u32`, not a number). An HTTP
    200 stream
    that fails with an error frame (OpenAI `data: {"error": …}`, or a Codex data-only error
    frame) is a mid-stream error like any other, whether its frames end in `\n\n` or
    `\r\n\r\n`. A response that arrived but cannot be used (an empty HTTP 200 body, a stream
    with no stop) still counts its call, with its usage and cost tail if it reported any. A
    summariser call made between tasks (a `/compact` after a task closed) belongs to the next
    task, in the bin ledger's task close and in that task's archive alike. The kernel drains
    these from `ApiClient::take_failed_calls`, and a failed turn persists the session spend
    like a successful one, so a one-shot run that errors resumes from its partial spend, not 0.
    A compaction summariser answer without usage counts as `usage_missing`; one with a cost
    tail (an `agent/` answer) counts the tail as its own call, as the turn loop does. The
    worker result for a run that made no call, if written, has exactly `usd: 0.0`
    (`CostSummary::ZERO`). A hooks fingerprint refusal writes no result. `subagent_end` omits
    a partial child cost rather than report it as exact. `chela logs` on a run with no `process_end`
    sums its `turn_end`
    lines (honouring their counters) and marks the total partial (the row too, even when cut
    before its first turn close) — before reading it, so a
    tail with nothing priced (a zero-call turn) is unknown, never `$0.00 + n/a`. Its
    `--summary` sums runs as
    `CostTally` does: a zero-call run's `0.0` is no priced evidence, so an agent whose only
    other runs are unknown reads `n/a` (JSON `null`), never `$0.00 + n/a`.
    A pre-`usage` log's close (`total_cost_usd: 0.0`, no `usage` key) reads the same way, as
    intended: its `0.0` is not a measurement either, so beside an unknown run it reads `n/a`; a
    legacy close with a positive cost stays priced evidence. The text renderer
    labels every close with the same `$X` / `$X + n/a` / `n/a` rule, and every error turn an
    interactive session survives feeds its running total (the cost only: no turn line is drawn
    for it); its `/status` and session end read the process total from the usage ledger, so
    compaction and side calls are counted, and on a resumed session they keep the restored
    calls of unknown cost (`$X + n/a`) while `process_end` stays process-scoped. The TUI's
    running cost also turns partial on a
    usage-missing `provider_usage` line or a close whose counters count one, and a zero-call
    `0.0` close adds no `$0.00`. A `task_end` / `process_end` close adds only the spend its
    turns have not already counted (side calls such as a priced `/compact`), never twice;
    whether it prices a call is read from its counters beyond the priced calls its turns
    counted, not from the dollars it adds (a priced zero-token call adds `$0.00`). A legacy
    close without `usage` prices a call only when its cost is above 0 (TUI and `CostTally`
    alike). Superset-compatible with
  `claude -p --output-format stream-json` where fields overlap; chela-specific events are
  additive so the existing multi-agents parser degrades gracefully.
  - **(chela#651 P1a) Framed sessions.** Every line carries an envelope `seq` (u64,
    monotone per process, assigned under the emitter lock so seq order equals write order);
    this is the only change to the default wire format, pinned by a golden test against
    the pre-P1a lines. In a framed session `seq` 0 is always `process_start` (chela#678):
    events the runtime build emits first (`policy_waived`, `mcp_init_failed`, a startup
    failure's cause) are held and follow it in order, and a startup failure is
    `process_start` (requested model, zero counts), its cause, then `process_end`
    `startup_failed`. With `--input-format stream-json` the first stdin line must be
    `{"type":"auth_init","key":<base64 32 bytes>}` (≤ 256 bytes, within 10 s); every later
    frame `{id, type, epoch, n, …}` carries `mac` = HMAC-SHA256(K, canonical JSON of the
    frame without `mac`). Session events:
    `input_ack {input_id, status: accepted|rejected, reason?}` for every authenticated
    frame, with `reason` one of `malformed`, `replay`, `duplicate`, `stale_attach`,
    `queue_full`, `not_delivered`, `steer_unavailable`, `no_turn_running`, `unsupported_in_this_phase`,
    `no_human_channel` (P1b: `user_shell`, `plan_decision` and `approval_answer`, and with P1c
    `read_file`, `share` and `external_edit`, `command` and `steer` (chela#609), carry the user's
    authority and are refused without `--approval-channel`, except for the limited
    `--allow-chat-commands` opt-in below. The approval channel requires framed input and a
    protected kernel process, or refuses to start: on Linux it
    makes the kernel non-dumpable and needs `kernel.yama.ptrace_scope` ≥ 1; on macOS (chela#609)
    the running chela must be signed with hardened runtime and no entitlements, with a valid,
    never-debugged signature (`csops` on itself, before any thread, child or key) on a machine
    whose System Integrity Protection configuration reads as zero (`csr_get_active_config`;
    any relaxation bit or a failed read refuses), and it then
    sets `PT_DENY_ATTACH` and a zero core limit; `chela doctor --json` reports
    `approval_channel {available, reason}`. Binary replacement and root are outside
    it, and under `--policy allow-all` the channel is not a security boundary), `unknown_request`, `action_mismatch` and `invalid_transition` (below), and `not_permitted` (chela#51: a `set_model` frame on a session started without `--approval-channel` or `--allow-set-model`);
    **interactive approval** (P1b, `--approval-channel` only): when the tier rule's
    `require_approval` is the only thing between a tool call and running it, the kernel emits
    `approval_request {id, tool, action, action_hash, tier, rule, reason, session_scope, action_display?, reason_display?, hidden_parts?}` (the optional `*_display` fields are masked copies for the operator-visible prompt, with `hidden_parts` counting what they hide; `action` and `action_hash` stay as hashed; one channel for the direct tool loop, skill bash steps and the `agent/` bridge) and waits (bounded:
    600 s, `CHELA_APPROVAL_TIMEOUT_SECS`; expiry is a deny with reason `timeout`; an interrupt
    or a session dir nobody has attached to is a deny too). A request withdrawn without an
    answer (interrupt, timeout, or no human any more) is announced as
    `approval_cancelled {id, reason: interrupted|timeout|no_human}` (chela#1192) so a UI can drop
    it; nothing is announced when an accepted answer won the race or the reader closed the
    registry. The answer is the frame
    `approval_answer {request_id, action_hash, decision: allow|allow_session|edit|deny,
    edited_command?}`: `request_id` AND `action_hash` (sha256 of the canonical `{tool, input}`)
    must both match, the first valid answer wins, a stale or second one is `unknown_request`,
    its `input_ack accepted` is written before the decision reaches the gate, so the ack
    precedes every event the decision causes (chela#726; an answer accepted as the wait times
    out is still honoured, waiting at most 10 s more for its delivery), `edit` (command tools
    only) is a new action that goes through the whole policy chain again, and `allow_session`
    pre-answers the same (rule, normalised action) for the rest of the session. `session_scope`
    (chela#1192 K5) is always `"exact_action"`: an `allow_session` grant covers that same
    (rule, normalised action) only, so a UI must not label it "always allow <tool>". The field
    is additive; a producer before it omits it and has the same semantics. A deny from any
    other layer (forbidden, git-safety, secret, phase, hook, headless) is never asked, and no
    other mode ever waits. **Default tier (chela#1192):** with `--approval-channel`, when the
    operator's `tool_tiers` names no command tool (`bash`, `monitor_start`), those tools default
    to `require_approval`, so a UI gets an `approval_request` without configuring a tier; an
    explicit tier on either (`auto_allow`, `forbidden`, `require_approval`) wins, and without
    the flag nothing changes. `--approval-commands auto` (chela#609; default `ask`, refused
    without the channel) leaves out this default tier only: explicit tiers and every deny stay,
    and the set frozen for sub-agents still names the command tools, so a child is refused them
    as under `ask`. With `auto` and a typed `--policy allow-all` (chela#678), or with `auto`
    and chela's own active default `workspace-write` sandbox, the set instead respects the
    tiers and `--profile` for command tools. The child can then run allowed commands without
    asking. It cannot spawn further children, and git-safety, the credential-command rule and
    the parent's sandbox hold in it. Hooks hold in a sub-agent only when they match the
    session that started it: the session passes a fingerprint of its hooks (sha256 of the
    canonical `hooks` value, key order ignored, no hooks equal to an empty section), and a
    sub-agent whose own hooks differ refuses to start before any model call or tool. A hook
    added, removed or edited in `config.json` during the session therefore refuses later
    sub-agents; restart chela to use the new hooks (`--sandbox workspace-write` keeps commands
    from writing chela's config, as long as chela's home is outside the workspace and
    `--allow-tmux` is not used).
    The default tier only adds an Ask: when credentials are on disk and no
    `--sandbox` confinement is active, headless denies `bash` terminally (chela#24) and that
    deny is never turned into a request. chela says so once at startup as
    `error {code: "bash_unavailable", fatal: false}` (held after `process_start` like
    `policy_waived`); start with `--sandbox <preset>` to make bash approvable. **Every
    interactive session (chela#462):** the same event, once, also opens an interactive session
    without `--approval-channel`: commands (bash) are off, and `--sandbox workspace-write` turns
    them on (or why a sandbox that was asked for is not active, in fixed words that never hold a
    path). A text session prints it as one `chela: …` line on stderr; a plain stream-json
    session emits it before `process_start`, as `policy_waived` already is. A one-shot run gets
    none. It is a startup statement, not a decision: given when the engine the run selected gives
    `bash` the terminal `headless.bash-capability` deny. In every mode that deny's own reason
    names the remedy the notice of that mode names (a one-shot run, which has no notice, the
    one an interactive session would name with the same override state: with an override that
    names the rule, "run commands confined"), then `--policy allow-all` as the explicit
    opt-out. Where the notice adds why a sandbox is not active, the reason points to the startup warning instead, because the
    reason reaches the model. If a policy override names that rule the notice
    says instead that commands can run unconfined, but other rules can still refuse a call, such
    as calls that need approval, calls made while the session is unattended, and calls after the
    expiry date of an override file entry. Other layers (tiers, hooks, profiles) can still
    refuse `bash` without it; no decision or exit code changes. Body dedup uses the whole
    original input after any routing prefix, before chat adds notes, within a 300 s window.
    Attachments and skills still distinguish requests. A body replay in framed input
    (for example, pasted `[Ping from …]` or `[Reply from …]` mail) makes no provider call:
    its accepted `input_ack` is followed directly by `turn_end {stop_reason: "duplicate_skipped"}`,
    with no `turn_start` or `message`. A host's non-mail `prompt` with a fresh frame ID runs
    even if its body matches; its body is still recorded to catch later pasted replays.
    Reused frame IDs are rejected by the reader while remembered, and replayed frame counters
    are rejected independently. TUI pane input keeps body dedup for prompts, but a framed
    idle steer with a fresh ID runs even if its non-mail body matches. A wake turn is not user input
    and is never dedup-skipped (two separate events can render the same wake text);
    `policy_evaluated {tool_name, verdict, policy_id, reason?, input_summary?}` is emitted for every tool-call policy outcome (allows and denials);
    **kernel notes** (chela#1192 K4): the advisory notes the kernel adds to a tool result for the
    model (several turns without a task goal; an edit without a plan) are not part of
    `tool_result.output`. Each is emitted once as `error {code: "goal_nudge" |
    "unplanned_edit_warning", fatal: false, message}` right after the `tool_result` it
    annotates. Additive and back-compatible: the `tool_result` and `error` shapes are unchanged;
    the output just no longer carries that leading note line. PostToolUse hooks still see it,
    and the kernel still prints it on stderr;
    **live text previews** (chela#1192 K1, opt-in `--include-partial-messages`, with
    `--interactive`; Codex/Responses, Anthropic and OpenAI-chat providers): the stream adds
    `message_delta {text}` events ahead of the `message` they preview. Each delta is display-redacted
    (known values + credential shapes + private-key blocks) at line granularity — text is held
    back until a newline, before an unclosed `-----BEGIN`, and before a tail that could still become a known
    value — so the deltas since the last `message_delta_reset` (or the call start), concatenated, are
    a prefix of the display-redacted `message` text of a call that has one text block, unless that
    `message` is withheld: it is then only `[REDACTED:unaligned]` (chela#601). A run of token
    characters and hidden forms beside a recognized marker also withholds the text if it has
    at least eight token characters and one hidden form before the end farther from the
    marker. Whole-text withholding applies
    only to final message text, tool result output, the paired error message
    and line, and session approval display text. It is off when `CHELA_SUBAGENT` is set.
    Other output, including streaming previews, keeps its ordinary redaction. A tool call
    ends a text block: the held tail is released and the next block is redacted on its own, as its
    `message` is, so a call with several text blocks streams the blocks back to back (no separator). The Responses
    stream flushes tool calls after all text, so a Codex call is one block; Anthropic ends a block
    where a `tool_use` block stops (the mapper's split); an OpenAI-chat call is one block. The contract is per
    `stream_live` call: no live state outlives it (chela#1192 PR-C, #1201 item 1).
    `message` stays the authoritative full text: a consumer that ignores `message_delta` sees
    exactly the previous wire, and without the flag no `message_delta` is ever emitted.
    `message_delta_reset {}` is sent iff `message_delta` was emitted and its attempt is then
    abandoned: a retry re-streams (the retry's deltas follow, from its start), the call fails,
    or the completed response fails validation; every `message_delta` since the last `message`
    or reset is void. The boundary is scoped to the provider call (`LiveSink::discard`), so a
    non-live call such as compaction cannot change another call's previews. A latched redactor
    (a later chunk would rewrite an already released line) stops the preview without a
    reset. No current pattern reaches it: a credential span that crosses a newline replaces
    only text after it, and a known value is held back while it could still match; the
    streaming property test asserts no corpus latches (#1201). Subprocess (`claude` CLI) turns
    do not send text previews. In stream-json (interactive and `-p`, excluding sub-agents),
    they send an authoritative `message` for nonempty text collected up to a tool intent;
    trailing text still arrives at turn end. Intents themselves are not announced as calls.
    Actual bridge requests emit `tool_call` before policy, with an opaque chela id, the
    internal tool name and the original input after wire redaction. Dispatch names must
    match a bridge name exactly; an unresolved name is announced as `unknown_tool`.
    `report_phase` and skill-derived phases are handled in outcome replay, in intent order,
    with the existing task-state and plan-snapshot updates. Live calls use the plan step
    published before the turn, if any; a mid-turn plan or phase change does not retag them.
    `tool_result` uses the same id as the call and carries the executor's typed display
    status when available. The renderer is shared with the direct path, but the separate
    bridge executor does not use the direct executor's context-adjusted result budget.
    A nonterminal policy denial emits `policy_block` before its error result. A terminal
    denial emits `policy_block` once the reply write to the subprocess completes or fails,
    then ends the turn without a `tool_result`. Emitted messages and tool events are not
    replayed or retracted. As on the direct path, `turn_retry` means a retry is scheduled;
    an interruption can still prevent it from sending a request, and the event does not
    undo dispatched tools.
    Covered fallback retries emit it after live agent output; the one image-free retry
    also emits it after live agent output, with zero backoff. A silent intent is not output.
    If a subprocess dispatches without a preceding intent, buffered text can appear
    after the call and result. Text output, compaction and sub-agent runs do not opt into
    live agent tool events.
    **live command output** (chela#386, opt-in `--include-tool-progress`, with `--interactive`;
    direct `bash` calls and live `agent/...` bridge `bash` calls only):
    `tool_progress {id, chunk}` carries the last 3 of the non-blank complete lines
    (joined by `\n`, new stdout lines before new stderr lines) that became safe to show since
    the last look, at most 1024 bytes (cut on a char boundary after redaction), at most one
    event per call per second, lossy. `id` is the call's `tool_call` id. A partial trailing line
    is never sent. Output that the result would withhold as a whole is not shown as progress either.
    At each drain a worker builds the `bash` output document a clean exit would produce from
    both streams so far, masks it as the result is masked (the one serialisation, the
    exact-value pass over it, the ingest credential scrub, the whole-text JSON display
    redaction, the final wire mask), and takes the redacted `stdout` and `stderr` strings out of it,
    so a mask that reads the pretty-printed document (a quote or `key: |` block over several
    lines, a `-----BEGIN` marker with a zero-width char, a key block whose header is on the
    other stream) is applied to the chunk too. It sends only complete lines that sit behind
    a hold-back (appending blank lines and a credential-looking value leaves them unchanged;
    a tail that could still become a known value, a line break or separator inside it
    included, is held) and are the same in two consecutive snapshots, where consecutive
    means different sequence numbers: new input arrived between them, and the worker never
    counts a re-run of the same snapshot as a second look. If a line already sent
    later redacts differently, or the document cannot be read back (a mask ran across the
    `stdout`/`stderr` boundary), progress for the whole call stops, never re-sent or patched;
    it also stops on a line over 64 KiB with no newline, more than 256 KiB of output, or a
    panic in the tap. One class no hold-back can prevent: text that a later `stdout` opener masks, to the end
    of the document and so stderr included, when it was sent before the opener was read: an
    unterminated PEM header, an unterminated quote, a `key:` or `key: |` block header, or a
    known value split across the streams. The final result is what to trust. Redaction runs on a worker thread, never in the loop that reads the pipes
    (it only copies at most 256 KiB, once a second, dropped when the worker is busy), and
    the sink runs there too (no pipe fds), so a slow consumer cannot delay the child. A
    delivery is made under a lock the call's end takes (it waits for one already running, at
    most 250 ms), and a chunk still queued is dropped. For a live agent bridge call the
    writer also checks for closure under its event lock, so no chunk follows its result or
    the end of its turn, even when a terminal denial leaves no result.
    Every event shares one ordered writer: a client that stops reading its pipe holds back
    the result and the end of the turn as well as progress, so it must keep reading.
    For direct calls, clients should still ignore a late chunk for an id that already has
    a `tool_result`. When present, `tool_result` stays the authoritative output: registered
    secret values are masked, as they are and as JSON writes them (`\"`, `\\`, `\n`), on the complete
    text before the long-result cut, the size is checked again after masking, and the cut keeps
    clear of a `[REDACTED:…]` marker that names a registered value or a known pattern (text with
    no registered value and no such marker is byte-for-byte the old cut; chela's few other notes
    in brackets can still be cut in two, which shows no secret). That is the text the tool
    returned: `read_files` masks before its own 24,000-byte cap too, while the other
    limits a tool applies while it reads (the 10 MB of `bash`, the page size of the web tools,
    a sub-agent's summary) come before any masking. The command's timeout,
    output cap, interrupt and process-group kill are the ones it has without the flag. Without the flag
    no sink exists and the wire is unchanged. `chela-tui` does not pass the flag itself (an older
    chela refuses it and would not start); given it (`chela-tui --include-tool-progress`), it
    shows the last line on its status strip while the tool runs and adds no row (chela#609). A line is shown once it has been seen in two
    snapshots, so the last line of a command that then goes quiet is not shown until more
    output arrives, and a command under about a second shows nothing; progress stops
    after the 256 KiB cap (a rolling window is a follow-up). A command that ends before the
    next one-second window sends its last lines only in `tool_result`;
    **user requests** (P1c, `--approval-channel` only, queued as work and run between turns
    in arrival order): `user_shell {command}` runs a command the user typed through the
    complete `bash` policy chain with one waiver, the tier rule's `require_approval` (the user
    is the approver); any other deny blocks it (`policy_block`, then `user_shell_result` with
    `blocked: <policy_id>`). The result `user_shell_result {id, exit_code, output, truncated}`
    (stdout then stderr, redacted, cut at 64 KiB) goes to the client only; the model sees it
    only after `share {shell_id}` names it, and then only in the next prompt, inside a per-share nonce fence that marks it as untrusted data (control characters stripped; a fence tag or the nonce inside the output is neutralised, so it cannot close the fence; P1c-1b, Warden r29) (the 16 newest
    results stay shareable; an unknown one is `error {code: share_unknown}`). `share` uses
    `shell_id` because a frame's own `id` must be unique;
    `read_file {path, max_bytes?}` (also work, acked at once and served at the next turn boundary,
    serialised with the agent's Edit/Write) reads a file under the session root: the complete
    `read_file` chain plus the #491/#517 secret path rules run on the requested path before
    anything is opened and again on the path the opened fd resolves to (`/proc/self/fd/N`; a
    different path is refused as changed during open); the walk is `openat` with `O_NOFOLLOW`
    on every component, so a symlink anywhere is refused; only a regular UTF-8 file of at most
    2 MiB (`max_bytes` can only lower it) is read; its whole content is scanned for configured
    secret values before any byte is emitted; and a change of `(st_dev, st_ino, st_ctime_ns,
    st_size)` while it was read refuses it. The opened object must also pass the N2 = B gate
    (P1c 3/N, PSak pin amendment 2026-10-13): Edit/Write recorded its exact `(dev, ino, ctime_ns,
    size)` this session from the fd it wrote through, before closing it, and the bytes read hash
    to the SHA-256 of what it wrote (P1c 3b; Edit, which writes most of the old bytes back,
    records only when the file as it was could itself be served; a recording failure is logged
    and emitted as `session_note {kind: identity_record_failed, path, errno}`), or it is committed, byte-identical and not ignored in the repo state
    pinned when the session was CREATED (git binary resolved off PATH outside the session root,
    gitdir, work tree, `HEAD` oid; persisted in the session dir as `read-pin` and only read back on
    a resume; the file is sealed with an HMAC under the session key, so a read-back pin must
    verify, and one naming a git this uid could rewrite, or already present in a new session dir,
    is refused; a user-writable binary is never pinned). Git runs with a cleared environment and no
    transport (no lazy fetch through agent config). At read time the gate walks the pinned commit and each tree on the path itself,
    re-hashing every object (`git_object_mismatch` if one does not hash to its oid), and the
    bytes read must hash to the final blob; `check-ignore --no-index` must exit exactly 1, with no
    warning, against both the work tree and a scratch tree of the pinned commit's `.gitignore` blobs.
    Otherwise it is refused `not_admitted` (incl. `not_a_repo_at_start`). All of one read's git
    calls share one 5 s deadline, each output read is capped at 16 MiB, and any failure (exit 128 or another code, spawn error, signal,
    non-UTF-8 or unparseable output, timeout) refuses as `git_unavailable: <what> exit <code> (<class>)`, a
    FIXED detail, never git's stderr (an agent can make git echo a secret config value there);
    no byte of git's stderr is written anywhere, kernel.log included: the detail carries a fixed
    class (`bad config`, `corrupt object`, `dubious ownership`, ...). The pin is taken after the runtime build
    (`--cwd` applied) and before process_start, and is never persisted if its git-derived paths
    hold a configured secret value. "Not a repo" is only `rev-parse`'s own
    answer. `external_edit {path}` (P1c 3b, work, `--approval-channel` only: `/edit` ran the
    user's editor) records no identity, so an edited file is served only if it is still committed
    unchanged; it marks every cached read stale, and the next prompt alone carries one system note
    naming each path edited since the last one. The result is `read_file_result {id, path, content,
    size}` or `{id, path, refused: <rule>}` with the reason on `policy_block`;
    **model switch** (chela#51, `--approval-channel` or `--allow-set-model` only, refused `not_permitted` otherwise): `set_model {model}` is a work frame, acked at once and run at the next turn boundary in arrival order with prompts, so a prompt sent before it runs on the old model and one sent after it on the new one; send `interrupt` first to switch now. `model` is 1 to 128 bytes, no control character, not starting with `-` (else `malformed`); a registry alias resolves as `/model` resolves it. The history is kept, and an `agent/` or `chela/` model not already in the chain is not built at runtime. Exactly one `model_switch_result {id, code, ...}` answers each accepted frame; on a success the audit `model_switch {from, to}` event comes just before it. `code` is `switched` (with `from`, `to`, `provider`, `provider_changed`, `in_chain`, `auth`: `ok|expired|unknown`; `in_chain: false` means the name was accepted as given and its spelling and sign-in are verified on the first turn, whose failure is that turn's normal error and is not undone), `already_active` (`from == to`), `invalid_model`, `restart_required`, `sign_in_required` (a stored login is expired, checked before any build) or `build_failed`. A failure changes nothing, carries the target's `provider` label and no model name or free text (detail goes to stderr, redacted). Only an explicit frame switches the model. A client of an older chela gets the frame refused `malformed`, so gate on that ack.
    **typed command** (chela#609): `command {name, args}` is a work frame, acked at once and run
    between turns in arrival order with prompts. The signature, envelope and fencing are checked
    first, then permission, then the payload's shape. Without `--approval-channel`, only the exact
    names `compact`, `goal`, `bg` and `bg_stop` are admitted, and only with `--allow-chat-commands`. With that flag
    alone, every other name, including `proactive` and `proposals`, gets `input_ack` with status
    `rejected` and reason `no_human_channel`, with no `command_reply`. A missing or non-string
    name is refused the same way. `--allow-set-model` does not admit commands. With the channel,
    `name` is normally one of `process_start.commands` (`status`, `bg`, `bg_stop`, `skills`, `model`, `tasks`,
    `orchestrate`, `goal`, `compact`, `retry`, `changes`, `diff`, `undo`, `redo`, plus `proactive`
    with `--proactive` and `proposals` with `--unattended`). For any admitted frame, `args` is
    a string of at most 4096 bytes in one line (no line
    break and no control character but a tab); for `model` it is empty or `--list` (a name goes through `set_model`), for `retry` empty, for `bg_stop` one
    monitor target of at most 80 bytes. Unknown names or invalid
    `args` are `malformed`. With the channel, a framed `proactive` or `proposals` command
    without its flag gets `command_reply` with code `unavailable`. Other extra keys are ignored.
    Both loops call the same functions, so the refusals are the same
    (`tasks` and `orchestrate` in a session with CLI restrictions, such as `--sandbox` or
    `--policy`; a sandbox set only as `sandbox.preset` in `config.json` is not one, as in the
    plain REPL: the workers of a batch that `orchestrate` starts then run commands without asking through this session's
    approvals, also when the session itself asks before every command), and the answer is redacted `command_reply` events. They go to the client and never into the conversation. Only the
    reader makes a frame, from a line of stdin, or of the input spool with `--session-dir`, whose
    MAC it verified: model text, tool output and wake text cannot run a command. In a
    proactive approval session over stdin, wake turns use the plain loop's wake gate after
    queued frames have run. A wake opens normal steering but does not change the human idle
    clock. A task state created by a wake is not a `/retry` target, but a wake can fail an
    already-live typed task without changing its origin. If the last failure was a wake
    and there is no retry target, `retry_failed` says the wake cannot be retried.
    A signed `proposals approve` runs with interrupts enabled.
    While a hard STOP is in force, each approval is refused before its action starts.
    A hard STOP keeps cancelling running turns and emits one `killed_by_switch` per hold.
    A resume reports an unseen hold before releasing it.
    A `tasks` command holds the next turn for up to about 34 s, while the
    reader goes on. A client sends the frame only when `commands` lists the name.
    `goal`, `compact`, `proactive` and `proposals` answer with one `command_reply` each, which has a
    `code`: `ok`, `refused` (the goal was not changed, the approval was refused, or a STOP file holds
    `resume`), `failed` (an approved command failed, the goal could not be stored, or wrong usage),
    `unavailable` (the session was not started with the flag, or a startup STOP left proactive
    wakes unarmed), `nothing_to_compact`, `interrupted` or `blocked` (a PreCompact hook or an
    unreadable goal). A `goal_state` event comes before each `goal` reply ([events.md](events.md)).
    A `bg` with empty `args` is answered by the reader directly, during a turn too, and a
    `bg_state` event comes before its reply ([events.md](events.md)), except with work-queue
    receipts on (`--approval-channel` and `CHELA_INPUT_EVENTS=1`): then `bg` keeps the
    ordinary queued path (`input_received`, `input_taken`, then its `command_reply`, with
    no `bg_state`), since a client may take a mid-turn `user` take as a turn boundary.
    A `bg_stop` takes one monitor `target` from `bg_state` (`monitor:session:…` or
    `monitor:bridge:…`) and is answered by the reader directly, during a turn too, without a
    model request or the work queue: `input_ack` accepted, then `bg_stopped {input_id, target,
    outcome}` with `stopping`, `already_finished`, `not_found` or `unavailable`, then its reply.
    It only asks the reaper to end that monitor now, through the same SIGTERM, grace and SIGKILL
    path as its time limit, so the reader never signals or waits; a program that ignores SIGTERM
    is killed after the grace time. `stopping` means the request was taken; a client reads `bg`
    again to see it gone. A malformed target stops nothing. The finished result stays readable
    by `monitor_check` and is marked `stopped_by_user` instead of `timed_out` when the user's
    stop ended the program.
    A turn counts as running while `compact`
    works, so an `interrupt` cancels it and leaves the history; one that comes later is refused
    `no_turn_running`. A billing error is the plain REPL's `credits_exhausted` `error` event, then
    the reply with `failed` and no lines; after another provider error the oldest messages are
    dropped without a summary and the code is `ok`. `retry` becomes a prompt before any check of a
    prompt runs, including skill and attachment checks. A retry of a stored goal runs even if
    the generated prompt repeats; a replayed command ID is still rejected by the reader. A retry
    that runs restores any saved task state and, in the framed loop, resets the task budget
    (the plain REPL resets it at task end). A skipped duplicate leaves task state and budget alone.
    Otherwise a task ends where the plain REPL ends it and the same rule picks
    the task to resume, but this loop never archives one: the session keeps the state, marked as
    ended, and the model still sees it. Both loops can resend a typed prompt that failed at the
    provider without a retryable task of its own, including after authentication and credit
    errors. Each accepted typed prompt replaces or clears the previous prompt's resend target,
    even if skipped as a duplicate. The resend bypasses body deduplication; framed
    chat keeps the original skill and attachments and checks them again. An oversized prompt
    is not resent unchanged. A wake-created task is not a retry target, but framed chat can
    still include its state when sending or resending a typed prompt. Plain chat archives that
    state when the typed turn fails, except on a transient error with `max_retries` set to 0.
    In framed chat, a prompt refused for its skill or an attachment blocks `/retry` until another prompt runs
    or is skipped as a duplicate. A skill that cannot be read leaves an open goal open. With
    nothing to retry the answer is the
    `error` event `retry_failed` alone.
    **Work queue receipts** (chela#609, `--approval-channel` and `CHELA_INPUT_EVENTS=1`):
    `process_start.input_events` is `true`. After its accepted `input_ack`, each ordinary
    queued work frame gets `input_received {input_seq, disposition: queue, waiting}` under
    the same lock. Before running it, the loop emits `input_taken {input_seq, source: user,
    kind, waiting}`. `input_seq` is the frame's `n`; `kind` is `turn` for a prompt,
    `command` for chat commands (including `/retry` and `/compact`), or `skip` for work
    that starts neither. `waiting` counts queued work after the event, including a frame
    popped but not yet reported taken or `not_delivered`. It counts steers that became
    prompts (a merged prompt counts once), but not steers in the running turn's inbox.
    Dropped queued work gets `input_ack` with `not_delivered`, not an `input_taken`.
    `bg` with empty `args` is queued and taken like other commands when receipts are on,
    and produces no `bg_state`. A well-formed `bg_stop` is refused `unsupported_in_this_phase`, never
    enters the queue, and is not listed in `process_start.commands`.
    Without either opt-in, ordinary work has no queue receipts and
    `process_start.input_events` is absent. The environment flag is not passed to children.
    **steer** (chela#609, `--approval-channel` or `--allow-chat-commands`, refused
    `no_human_channel` otherwise): `process_start.steer: true` advertises support.
    The reader decides and acks under the same lock that ends the turn. A running turn reads the
    text at its next step. With `only_this_reply` absent or `false`, if the steer cannot enter
    the turn (idle, `compact`, or past 64 steers in one turn), it queues as a prompt or is
    refused `queue_full` if the work queue is full. An accepted steer always
    gets its existing `input_received` (`steer` or `steer_as_prompt`), numbered by the frame's `n`.
    A steer queued as a prompt also gets a take with `source: user` when work receipts are enabled.
    For legacy steers, leftovers run in arrival order as one prompt before queued work, emitting
    `input_taken` with `source: steer` and the first frame's `n`. After a transient failure this
    only happens with `max_retries` 0: by default, exhausting the retries is a hard error.
    A stop, session end, hard error, or exhausted context drops the leftovers;
    a duplicate check can skip the merged prompt. In either case every dropped id gets a second
    `input_ack`, `rejected` with `not_delivered`. A hard error takes the whole turn out of the
    conversation, so this includes the steers which that turn had read: the model may have acted on
    them, and sending one again may do it twice. Missing, non-string, or blank `text`, and any
    `skill`, `attachments`, or `steer_ids` key are `malformed`. A steer never answers an approval
    or runs as a slash command.

    With `process_start.steer_outcomes: true`, `steer` takes an optional boolean
    `only_this_reply`, covered by the MAC like every field. `false` means the same as leaving
    it out; a non-boolean value is `malformed`. A reply-only steer is rejected with `steer_unavailable`
    if no turn can take it (including a closed or full inbox), never queued as a prompt.
    Just before the request that first includes framed steers, the session emits
    `steer_applied {input_ids:[…]}`, in message order, with the ids their `input_ack` carried
    (frame numbers restart when a client reattaches). From then on the steer belongs to the
    reply, like its prompt: if the request cannot be sent (a refused budget, no free provider
    slot) or fails, the turn's error is the answer and no rejection follows a reply-only steer.
    The scope is about admission: an applied steer stays wherever the reply's history is kept
    (rolling a failed request back drops it). An `agent/…` turn applies only what arrived
    before its single request. The receipt requires no input-events opt-in. Rollback can
    re-offer a steer without repeating the receipt; legacy steers can still fall back
    or get `not_delivered` after rollback. An accepted reply-only steer gets either
    that receipt or one rejected `input_ack` with `not_delivered` at the end of the turn,
    before any next queued input starts. It never gets both; process death can prevent
    either from being written.
    **`--allow-set-model`** (framed interactive input only, else a usage error): accepts
    `set_model` without the approval channel and only adds permission for that frame. It
    changes no policy, sandbox or approval tier and is not passed to sub-agents. The frame MAC
    is then the only check. The key is held by the client that sent `auth_init` and by the
    kernel's memory, and unlike `--approval-channel` the flag does not harden the kernel or
    refuse an unprotected host. A `--sandbox` command cannot read either memory (Linux: its own
    user and PID namespaces; macOS: a deny-default Seatbelt profile) and so cannot forge a
    frame, although it can write `input.ndjson` when the session dir lies inside the work folder
    (bad MACs are dropped and replays fenced by `epoch` and `n`). A process outside the sandbox
    running as the same user (hooks, MCP servers, verification commands, a command under
    `--allow-tmux` or with no sandbox) can forge one where the OS lets it read that memory
    (Linux `kernel.yama.ptrace_scope` 0; macOS developer access to other processes; root). A
    forged switch changes spend and can send the whole conversation to another provider that has
    a credential; it cannot name an endpoint. The MAC carries no session id, so a client uses a
    new key for every session: with a reused key, another session's signed `set_model` can be
    replayed. `chela doctor --json` reports `allow_set_model`; a chela without that key refuses
    the flag as an unknown argument.
    **`--allow-chat-commands`** (chela#761, framed interactive input only): without the approval
    channel, admits signed `steer` and the `compact`, `goal`, `bg` and `bg_stop` commands, and nothing else.
    The client can already send a signed `prompt`; these frames do not grant new tool, file,
    or approval authority. The process is not hardened, so the frame MAC is the only
    authenticity check. Use a fresh key per session. The flag does not enable attachments,
    proactive mode, or ordinary input receipts, does not change policy or sandbox, and is not
    passed to sub-agents. A goal set this way is the operator's goal: it can replace an earlier
    operator goal and, when the session is saved, is still there if you continue without the flag.
    Setting it does not start proactive mode. `compact` runs the operator's configured `PreCompact`
    and `PostCompact` hooks with the `manual` trigger. They get the text given with the command,
    cleaned and cut at 2,000 characters, and `PostCompact` output can be added to the model's
    context. There is no approval prompt for this, and the client cannot choose the program. The flag is independent of
    `--allow-set-model` and adds nothing with the channel. `chela doctor --json` reports support as
    `allow_chat_commands`.
    **prompt skill** (chela#65 item 6, no channel needed): `prompt {text, skill?}`, where `skill` is a name from `process_start.skills[].name` (`[a-z0-9][a-z0-9:_-]{0,63}`; any other shape or a non-string is acked `rejected`/`malformed`) and `text` is then the skill's `$ARGUMENTS` and may be empty or absent. Without `skill` the frame is unchanged and `text` must be non-blank. The ack is `accepted`; at the turn boundary the name is looked up in the filesystem skills (the same set as the REPL `/name`; built-in skills are not resolved). A known skill emits `skill_loaded {name}` (the validated name only, never the skill text), then runs the turn with the skill as system context for that turn alone (the next prompt has none). An unknown name gives one non-fatal `error {code: unknown_skill}` and an unreadable file `error {code: skill_unreadable}`; both run no turn, emit no `skill_loaded` or `turn_start`, and the next prompt works. The skill body appears in no event;
    **prompt attachments** (chela#1330, `--approval-channel` only, as `read_file`: a prompt that carries an `attachments` member of any shape is acked `rejected`/`no_human_channel` without the channel, and a prompt without the member is unchanged): `prompt {text, attachments?}`, where
    `attachments` is 1 to 10 distinct non-blank strings of at most 4096 bytes without NUL, each a
    path relative to the session root pinned at start as for `read_file` (chela#1433; an absolute path under the root is accepted; `..` may not leave it);
    another shape is acked `rejected`/`malformed`. At the turn boundary each file is opened as
    `read_file` opens one (lexical root check, `openat` from the pinned root fd with `O_NOFOLLOW` on every component so any
    symlink is refused, the resolved-path and `(st_dev, st_ino, st_ctime_ns, st_size)` checks around
    the read, `O_NONBLOCK` and a regular-file test) and then through the SAME N2 = B gate as `read_file` (chela#73 r2): the one `user_read_gate::admit` on the opened object and the whole file's bytes, built by the one `with_session_gate` that `read_file` also uses, so the rules cannot drift. Only a file committed at session start (byte-identical, not ignored) or one the session wrote is admitted; an untracked `.env.local`, `.npmrc`, `id_rsa` or `*.tfstate` is not. The gate needs the whole file, so a file over the 2 MiB read cap cannot be verified (`attachment.unverifiable`). The gate's refusals map to `attachment.not_admitted`, `attachment.git_unavailable`, `attachment.git_object_mismatch` and are `policy_block`s as for `read_file`.
    The `read_file` policy evaluation (tier rule's `require_approval` waived, as for `read_file`) and the
    #491/#517 secret path rules run before the open and on the resolved path; a policy deny is the fixed
    `attachment.policy` with no policy detail. A DENIED attachment (the gate, the policy, the secret path rules; not a path, symlink or root failure) is left out and the turn goes on with the others: the model block holds `[attachment i/n: <label>, not attached — denied by the read policy (<rule>)]` and no content, and the user gets one non-fatal `error {code: attachment_denied, message: "attachment i/n (<label>) not attached: denied by the read policy (<rule>)"}` per denial (label and rule only). A name for a denied file (`./x`, `a/../x`, a hard link) is gated again, never "same file"; a symlink is refused as before. The text read is scanned for configured secret values over a
    window that reaches past the cut by the longest configured value, and every path label (the name in
    the header or summary line) is scanned too (`attachment.secret_content`); with no usable redactor, or a
    longest value over 2 MiB, nothing is read. Text is appended to the prompt as `\n\n[attachment i/n: <path>, <size> bytes]\n<text>\n[end attachment i/n]`
    under one 100000-byte budget shared in order; the part over the budget is cut at a character
    boundary and followed by `\n[truncated: showed S of N bytes]`; once the budget is spent a later
    text file is `[attachment i/n: <path>, <size> bytes, not inlined — attachment budget used]` (a binary one is still sniffed and gets the binary line below). The block goes to the model only: memory recall, delegation parsing and ping routing read the original prompt. The block is also kept out of durable history (chela#76): the session and its store hold the prompt plus `[prompt attachments: N bytes, sent with this turn only and not kept in history]`, each provider request of that turn expands the placeholder, and later turns see only the placeholder; a turn stopped at the kernel’s initial attachment interrupt check leaves no message (chela#77). The context estimate counts the expanded text; if compaction moves the message the block follows it, and if compaction folds it into a summary the request's system prompt says the attachment content is no longer available (never a bare placeholder as if seen). File text and path labels reach the model with credential shapes (`pattern_scrub`, not only configured values) masked and the frame markers defanged with a space after the bracket: any `[` (or fullwidth `［`) whose following letters, with case, spacing (NBSP, zero-width and bidi characters included) and character width folded away, spell `attachment`, `end attachment`, `truncated` or `prompt attachments`; when the read stopped before the end of the file the last window of the masked text is never shown, so a credential cut by the read limit leaves no prefix even when masking shrank the text (the cut is not trusted to sit at the budget); a label is one line with brackets turned to parentheses; a second path to a file already inlined (`a.txt`, `./a.txt`) is noted, not repeated. The expanded block is bound to the turn's own user message by its stable id and role, so an older identical placeholder or an assistant echo of it never takes the block. Not covered: hardlinks that the gate admits (as `read_file`). The input dedup key covers a digest of the whole block, so the same prompt with a different attachment is not a duplicate (chela#75). A file
    with a NUL in its first 8192 bytes or invalid UTF-8 is `[attachment i/n: <path>, <size> bytes, binary
    — not inlined]`. All or nothing for structural refusals: one refused file refuses the prompt before any provider call,
    with one non-fatal `error {code: attachment_refused, message: "attachment i/n refused: attachment.<rule>"}`
    (no file content) and no turn. Rules: `path`, `symlink`, `changed`, `not_regular`, `not_found`,
    `policy`, `secret_path`, `secret_content`, `secret_scan_unavailable`, `root_changed` (the pinned root was
    renamed or replaced: checked before the walk, after the open and after the read), `root_unpinned`, `unsupported_os`, `io`. A prompt without
    `attachments` reaches the model unchanged;
    **prompt files** (Refs #10, Unix): a framed `prompt` may also carry `files`, an array of
    1–10 objects with exactly `path`, `sha256` and `name`. `path` is absolute, NUL-free and at
    most 4096 bytes; `sha256` is exactly 64 lowercase hex digits; `name` is a nonblank label
    of at most 255 bytes with no control characters and is never opened. Invalid shapes and
    `files` on a non-prompt frame are acked `rejected`/`malformed`. A nonblank prompt or a
    skill is still needed. `attachments` and `files` may coexist; only `attachments`
    needs `--approval-channel`. The signed frame commits to the file bytes by hash.

    At the turn boundary (also on `retry`) chela opens each file with `O_NOFOLLOW` on the
    last component and `O_NONBLOCK`, requires a regular file, and verifies SHA-256 over the
    same in-memory bytes it uses. `prompt_file.unreadable` covers not found, symlink,
    non-regular file, I/O failure and hash mismatch alike; `prompt_file.too_large` means
    the file exceeds 5 MiB and reveals only size information (not content). The shared MCP
    image header checks recognize PNG, JPEG, GIF and WebP regardless of name; otherwise
    NUL-free UTF-8 is text, and other content is `prompt_file.unsupported`. Text uses the
    attachment framing, masking, marker defanging, secret scan and turn-only persistence,
    spending what's left of the shared 100,000-byte budget. Legacy `attachments` charge
    the text they inline after masking and marker defanging; `files` charge source bytes
    before masking. Configured secrets in text or labels yield `prompt_file.secret_content`;
    an unavailable secret scanner refuses with `prompt_file.secret_scan_unavailable`.
    On `agent/` models, the prompt text, including text from `files` and legacy
    `attachments`, stays in the subprocess's own transcript even though chela's history
    keeps only placeholders for the attached files.

    A picture is on the prompt's own user message after the text, not a tool result.
    Image bytes, including metadata, are not scanned for secrets. History
    keeps `[image: png, N bytes]`, never the picture's path or label. The request and session
    cap pictures at 20 and 15 MiB, newest first; a prompt that on its own exceeds the cap is
    `prompt_file.too_many_pictures`. A picture on a model without vision (including `agent/`
    models) is `prompt_file.model_without_pictures`. One refused file refuses the entire
    prompt before a provider call: one nonfatal `error {code: "prompt_file_refused", message:
    "file i/n refused: prompt_file.<rule>"}`, with no path, name or content.

    `process_start` and a successful `model_switch_result` carry `pictures: bool`. To check
    names without signing in or using the network, run
    `chela models --pictures <model> [<model>...] --json` (1–600 names). It resolves registry
    aliases and built-in shortcuts as `/model` does, returning
    `{"pictures":{"<model as given>":bool}}`. It uses the default registry lookup, not a
    registry supplied only via a session's `--model-registry` flag. The same provider rules
    apply offline and in a live session: a name no provider rule allows is false.
    `chela doctor --json` advertises `prompt_files: true` on Unix.

    **plan mode** (P1d, `--approval-channel` only; `propose_plan` is not offered otherwise
    and is refused if called): `propose_plan {steps: [{id, title}]}` (1–32 steps, unique ids
    of `[A-Za-z0-9._-]{1,64}`, titles 1–200 characters after removing Cc, Cf,
    Default_Ignorable_Code_Point, U+2800 and U+2028–U+2029) emits
    `plan_proposed {plan_id, plan_hash, steps}` and blocks once, under the approval wait and
    timeout, for `plan_decision {plan_id, plan_hash, decisions: {step_id: approve|skip}}`
    (every proposed step named, at least one approved) or `{plan_id, plan_hash, decision:
    cancel}`. `plan_id` is `plan-<n>-<8 hex>` (a per-process nonce) and the answer must echo
    `plan_hash` (sha256 of the canonical `{plan_id, steps}`). `Plans` is the single writer:
    each transition records the state, emits its event and wakes the waiting gate under one
    lock, so `plan_resolved` precedes the tool result and the model is always told the
    recorded resolution. Acks: a wrong hash `action_mismatch`, a bad shape `malformed` (both
    leave it pending), a stale, second, old-revision or unknown decision `unknown_request`.
    While an approved plan executes (P1d-2), the model reports each step with
    `plan_step {step_id, status: started|done|failed}` (only an approved or retry-requested
    step can start; a refusal is a tool error and emits nothing), and the client may send
    `plan_decision {plan_id, step_id, decision: retry|cancel}` (retry only a failed step,
    cancel only a step not yet `skipped`/`done`/`cancelled`; otherwise `invalid_transition`)
    or `{plan_id, decision: cancel}` for the whole plan; each is a `plan_progress
    {plan_id, step_id?, status}` (`started`, `done`, `failed`, `retry_requested`,
    `cancelled`). Decisions reach the model as notes, never pre-empting a running tool:
    fixed text built from ids only, in ONE separate user message after the tool batch (or
    leading the next prompt between turns, both done by the kernel), at most 8 step notes per drain with the rest
    counted in one line, a plan cancel always listed. A note is lost only by these rules:
    a superseded plan's step notes (logged); a plan cancel replaces that plan's step notes
    with its one plan note; the step notes over the cap (counted in the message and
    logged); teardown discards what no turn will read (logged); a forced exit before
    teardown (second signal, `_exit`) has no delivery guarantee and no log. Closing the registry keeps
    the queue for a turn still running. A note the kernel took is not lost to a rollback: a
    retried attempt delivers it again, and a failed turn keeps it, logged, to lead the next
    prompt (so teardown after a failed turn drops it with only that log line).
    A process that reaches teardown emits exactly one `plan_resolved {plan_id, outcome,
    approved?, skipped?}` per proposal, `outcome` one of `approved`, `declined`, `timeout`,
    `interrupted`, `no_human`; an approved plan ends with a plan-level `plan_progress
    {plan_id, status}` (`superseded` by a new proposal, `cancelled` by the client,
    `no_human` at close), which covers
    every step not yet terminal (step statuses do not change). Plan mode is advisory: skip,
    cancel and decline never block a tool, and a client must not present plan approval as
    a permission boundary. **T5 obligation:** render a plan-level `plan_progress` as the end
    of every open step; if `process_end` is missing and the session is dead, treat every open
    plan as `no_human`. A plan event that cannot be written (a caught emit panic or a
    poisoned registry) fails the session closed, and `process_end.exit_code` equals the exit
    status in every framed session; a gate never reports `approved` once the session has failed closed;
    `input_rejected {count, bytes, since_seq}` and
    `attach_rejected {reason: stale_hello, epoch, count}` aggregate unauthenticated lines
    and stale hello copies, at most one of each per second; `attach_changed {epoch, nonce_c}`
    answers an accepted hello (followed by the latest `plan` snapshot as a replay when one
    was emitted); `process_end.reason` (only when not a user `end`) is one of
    `input_spool_overflow`, `idle_timeout`, `signal`, `reader_dead`, `signal_thread_dead`,
    `startup_failed`, `delivery_failed`. Only `--session-dir` sessions end after 24 h
    without work (`idle_timeout`). Stdin sessions have no idle limit. At stdin EOF, the
    active turn and queued frames finish. When the model stops, background results that are
    ready then, or within 100 ms, are still delivered; the turn does not wait longer for
    agents that still run. The normal exit sweep stops those, then the session ends
    (`reader_dead`).
    The `--session-dir` spool (`<dir>/events.ndjson`) is the authoritative sink for
    directory sessions, and stdout is unused. **Interrupt** (P1a + P1a-int) ends
    the turn `interrupted` and the session stays alive. See §7 for which operations it stops.
    A second terminal signal stops waiting for the turn and exits with `128 + signal` after
    the bounded group sweep. Tier 3 (chela-tui) remains an add-on client per §5, on P1b–P1d plumbing.
    On Linux and macOS the terminal UI can answer approvals by default when supported.
    `--answer-approvals` also asks before commands that would otherwise run without asking;
    `--no-answer-approvals` turns off answering here. With approvals enabled, it writes the framed input
    itself (`crates/chela-tui/src/wire.rs`): the `auth_init` line first, then one signed frame per
    user input, with ids `t<n>`. It sends `prompt`, `set_model`, `interrupt`, `approval_answer`,
    `plan_decision` (a plan whole: every step approved, or `cancel`) and, for the names in
    `process_start.commands`, `command`, and refuses the other slash commands locally. A card takes a key only 750 ms after both its first draw and the last key or
    paste, and never a ctrl or alt chord. An edit starts from the `command` of the action, and the
    answer carries the text of the edit box as it is. If chela refuses to enable approvals at startup,
    the UI says why and tries once without them, keeping typed input and the requested resume.
    Other startup errors are shown without retrying.
    chela-tui holds the same key as chela, so it hardens itself before it makes one: on Linux it
    stops being dumpable; on macOS (chela#609) it must be signed with hardened runtime and no
    entitlements, then sets `PT_DENY_ATTACH` and a zero core limit. System Integrity Protection is
    checked by chela alone, before it reads the key.
  - `turn_end.stop_reason` reports **how the turn ended** and nothing else: `done`,
    `done_failure`, `assistant_stopped`, `context_exhausted`, `error`, `panic`, or
    `interrupted` (framed sessions, chela#651 P1a — the session stays alive). `done_failure` is a
    `done` call whose `success` field said the agent did not accomplish the task; it is
    additive, so `done` keeps its existing meaning and every consumer matching it still
    works. `panic` is additive in the same direction (chela#367): it is emitted only
    on the run_turn panic path, where the wrapper closes the turn before
    `resume_unwind` so a consumer keying on `turn_end` does not see an unclosed turn;
    the terminal `error {code: "panic", fatal: true}` beside it carries the payload
    message — the stop_reason names the ending, the error event carries the detail. `turn_end.context_exhausted` is a
    separate boolean, omitted when false. The two are independent facts and one string could
    only carry one of them — until chela#35 an exhausted turn reported
    `stop_reason: "context_exhausted"` and the ending was discarded, so a grader could not
    tell "hit the limit having claimed completion" from "hit the limit having given up".
  - **`stop_reason` narrowed once, and has since widened again — the two are not the same
    change.** chela#35 removed the value `"context_exhausted"` because it OVERRODE the real
    ending; that was the only narrowing any field in §7 has had, and a consumer testing for
    the string had to move to `turn_end.context_exhausted`. chela#108 (M3) reintroduces the
    value in the additive direction: it is now an ENDING in its own right — the loop stopped
    because compaction could not free enough room — and it overrides nothing. A turn that
    merely measured over threshold still reports `done` or `assistant_stopped` with the
    boolean set, exactly as chela#35 left it.
- **Exit/error codes:** 0 = clean, 1 = task failed, 2 = policy fail-closed block unresolved,
  3 = provider authentication failure (credential resolution failed at startup, or an otherwise
  clean plain chat or framed `--approval-channel` chat with `CHELA_TERMINAL_CHAT=1` ends
  after an authentication failure with no successful turn since; a signal-ended framed
  session is not upgraded to 3), 4 = context exhausted after compaction,
  10 = internal error (in a framed session also the fail-closed exit: spool write error,
  reader or signal-thread death, input-spool overflow, a failed `auth_init`/detach
  bootstrap — named by `process_end.reason` when the spool is still writable; plain
  `--interactive` reports the same fail-closed exit and `process_end.reason` for its own
  signal-thread death). One exception to the code list itself: a turn that PANICS emits
  `process_end.exit_code: 101` (chela#370) — the Rust panic exit code the process will
  actually report as `$?`, not `10`. This is scoped to the panic path: delivery failures
  can still rewrite the process return after a `ProcessEnd` has already been emitted, so
  consumers must not treat wire/`$?` equality as a universal invariant. The panic is then
  re-raised (`resume_unwind`), which preserves the panic hook's message/backtrace; the
  wrapper emits `error {code: "panic", fatal: true}` +
  `turn_end {stop_reason: "panic"}` + `task_end {exit_reason: "panic"}` before it goes.
  `total_cost_usd` on that path is the spend already logged before the panic, the
  panicking turn's priced responses included (chela#369, chela#758) — a lower bound, since a
  response in flight when the panic hit is never logged.
  - Two of these are narrower than this list once read as a promise, and are stated as they
    are rather than as they were planned. **3** has two producers: a credential that could
    not be resolved before the run started, and a failed `chela login`. An auth failure that lands
    once the run is under way — a revoked key, a mid-run expiry — is retried on the same model
    (30s/60s/120s backoff with a credential reload, chela#627); if it persists, `-p` exits 3
    (`provider_auth`) and the REPL keeps the session, exiting 3 at the end only if that auth
    failure was never resolved.
    **4 is implemented as of M3 (chela#108)** and was RESERVED-and-unemitted before it, on
    the rule that a code nothing produces is a claim of support that does not exist. It requires
    the token budget to have said the context was full, and then one of two things: compaction
    ran and left the session still over its local target with nothing left to drop, or the
    window is past the critical mark and compaction freed nothing at all. The second is the
    case where the provider's token count and chela's local estimate disagree — the session
    looks small while the context is full — and without it that case has no exit but the
    iteration ceiling. Either way the turn reports `TurnEnd::ContextExhausted` and
    `stop_reason: "context_exhausted"`. It is NOT emitted for a turn that merely measured
    over threshold; that still exits on its own ending with `turn_end.context_exhausted` set,
    which is the distinction chela#35 established. The two can disagree in the second case:
    the ending is `context_exhausted` while `turn_end.context_exhausted` is `false`, because
    the session genuinely was under its local target.
  - **Exit 1 has two unlike producers, and a caller that treats them alike will be wrong
    about one of them.** (a) The agent REPORTED failure through `done`'s `success` field —
    its own account, which nothing in the run checks; a model that claims success it did not
    achieve still exits 0. (b) The turn ERRORED before completing — a provider fault, a
    truncated stream, or the iteration ceiling — which is the harness observing a failure
    rather than the model asserting one. Automation that treats exit 1 as a soft,
    unverified signal will silently swallow (b); `turn_end.stop_reason` and the terminal
    `error` event's `code` separate them on the wire. Grading a run against its actual
    result needs a verifier, which does not exist — the bench harness grades from the JSONL
    stream instead, and a real verify phase remains future work (chela#28).
  - **Exit 0 is not proof the task was done either**, in two ways. An agent that stops
    calling tools without ever calling `done` ends the turn as `assistant_stopped` and exits
    0, because it claimed nothing in either direction; reading that silence as failure is a
    separate decision (chela#28 option 3). And a turn that merely MEASURED over the context
    threshold still exits on its own ending, so it can exit 0 with
    `turn_end.context_exhausted` set — exit 4 is reserved for the narrower case where
    compaction ran and could not free enough room, per the exit-4 note above. In both cases
    `chela … && next-step` proceeds on a run
    that may have accomplished nothing. Both distinctions are on the wire —
    `turn_end.stop_reason` and `turn_end.context_exhausted` — and neither is visible to a
    caller that only reads the exit code.
- **Cancel/interrupt:** `interrupt` drops the in-flight direct API request on the next token
  check (about 100 ms) and tears down `agent/` provider and bash groups with TERM, then KILL.
  A surviving Chela child gets up to 250 ms to sweep its groups after the up-to-5 s TERM
  grace, before KILL and reap; waiting for a busy child's lock counts against that time. The token also stops sub-agents that observe it, including
  background sub-agents that see it before the next turn resets it. A stopped sub-agent
  sweeps its groups, including monitors, if it can still run and finishes in that time; a
  command that is only starting can be missed. Other tools finish before `turn_end {stop_reason: interrupted}`;
  `interrupt_pending {tool}` reports the wait (MCP has a request timeout; a blocked syscall
  has no bound). `await_reply` checks the token on each ~100 ms poll instead. When a turn
  ends as interrupted after opening a history entry, the kernel attempts to save the
  current history, spend, and an interruption note, but not unfinished streamed text.
  Compaction can fold prompts and earlier work into a summary. If an interrupt stops a
  retry before it starts, the kernel saves the history from the attempt it was about to
  retry. A failed attempt is rolled back by message id: the messages that existed before
  the attempt and the ones a compaction added during it (its summary or fallback notice,
  and a `PostCompact` note) stay; the attempt's own messages go and that compaction is not
  undone or repeated. A finished background result, or the result of a `monitor_check` or `monitor_stop`, that the
  rollback takes out of the history comes again with the next request, unless a compaction kept it in the summary
  or another kept message (then it is already in the history and does not come twice). In a run that keeps its session, a result waiting
  for the next request is saved with it, so a chat started with `--resume` or `--continue` carries it once; at the normal end of a run,
  finished background results and finished monitor results that were never read are saved too when they are
  already available without waiting (one that ended in the last few seconds may not be); a run ended by a signal saves none of them and does not say so; a one-shot run that keeps its session says on stderr what was saved and what was not. `--continue <id>` restores the last saved history and uses the next
  turn number.
  Framed stdin EOF alone drains queued work.
- **One-shot signals:** TERM, INT, HUP and QUIT sweep tracked groups before exiting by the signal. With
  `--output-format stream-json`, a signal-ended one-shot writes `process_end` (`exit_code` `128 + signal`,
  `reason: "signal"`) as its last event, once, and not after a partly written line or before the event stream
  is open (a signal in the first moments of the start); the write waits at most
  200 ms, so a reader that does not read cannot hold the exit.
  A process's own thread can still reap an unowned group leader while the sweep holds its group number.
  A nested `chela -p` started by a command gets the same signal grace as the outer one-shot,
  so a TERM-ignoring command inside it can outlive both.
  In a one-shot run the `claude` CLI has no controlling terminal (`/dev/tty` does not open).
- **Forced framed exit:** A second TERM kills tracked command groups without a TERM grace.
  Chela sub-agents share up to 250 ms from the start of the request pass to kill their own
  tracked groups. Busy sub-agents are retried after ordinary groups are killed. At the
  deadline the parent sends SIGKILL to any sub-agent groups that remain. One whose
  owner is busy gets it as soon as the owner is free, without holding up the others. This
  is a sweep window, not the total time to exit.
  The TUI still sends SIGKILL to the session 500 ms after its second TERM if the session is
  still running. A sub-agent that cannot run its cleanup can still leave separate command
  groups behind.
- **Approval/policy events:** `approval_request` surfaces 3-tier classification
  (auto_allow / require_approval / forbidden) to the caller; pool can auto-answer per
  agent config or escalate to นุด.

## 8. Benchmark Suite (build FIRST — the dev loop)

10-15 real tasks replayed from dev-task history ("fix issue → PR → review" shaped),
each with mechanical pass/fail (tests green, PR diff matches ACs). Measured per commit
of chela like TDD. Targets:

- task success rate vs claude-code / codex / thclaws baselines (numbers, not vibes)
- stall rate (the dev-thclaws killer — 2 stalls 2026-07-23)
- tokens + cost per task
- edit-tool failure rate (string-match miss / retry count)

No benchmark numbers → no migration decision. This suite is also the Phase 1 diagnosis
tool for WHY thclaws stalls (replay + transcript capture).

### 8.1 Measurement protocol (codex R2 issue 4)

- **Denominator:** 15 tasks × 3 repeat runs = **45 runs per harness per suite pass**.
  Pass rate = passed runs / 45. Repeats catch nondeterminism; single-run rates are
  not citable.
- **Timeout:** 30 min wall-clock per run. Timeout = fail. **No retries within a run**
  (retry-on-fail would mask stalls — the thing we're measuring).
- **Stall definition:** no ARI event for 600s while `busy` (matches §7 `stall_timeout`).
  **Unrecovered stall** = stall that does not self-recover within one additional
  heartbeat interval. Metric: unrecovered stalls per 45 runs.
- **Same-model control:** all harnesses run the identical model via claude-sub
  (decision Q3) on the same tasks, same seed repos, same day. Harness is the only
  variable.
- **Latency bound:** p95 task wall-clock per suite pass, compared to the claude-code
  baseline measured on the same day (env drift guard).
- **Baselines measured FIRST:** claude-code, codex, thclaws each get a full 45-run
  suite pass before chela v0 exists — exit criteria in §9 reference these numbers,
  not folklore.

## 9. Roadmap

| Ver | Deliverable | Exit criteria |
|---|---|---|
| **v0 — prove the loop** | headless binary, 1 provider (claude sub), 5 tools (read/edit/bash/grep/done), stream-json out | ≥60% run-pass rate over 45 runs (protocol §8.1) |
| **v1 — smarter core** | task state machine, policy engine, compaction, persistent REPL (CLI tier 2), script-RPC | pass rate ≥ thclaws baseline; 0 unrecovered stalls across 45 runs; p95 task time ≤ 1.5× claude-code baseline |
| **v2 — ecosystem** | MCP client (Oracle/Soul/ck), hooks (SessionStart/Stop/PreToolUse parity), sub-agent spawn (the `agent` tool, chela#750), skills loader (agentskills.io) | PRP skills run; hook parity checklist green |
| **v3 — fleet** | multi-provider routing (codex sub, GLM), Agent Runtime Interface in pool, migrate dev agents (strangler: dev → vera → devlead → orchestrator) | ≥1 dev agent on chela in production for 2 weeks, success rate ≥ claude-code baseline |
| **v4 — human surface** | Rich TUI client (CLI tier 3) over stream-json | นุด daily-drives one interactive session |

Migration order rationale: dev agents first (review gates catch failures), orchestrator
(psak) last (orchestration quality failures hurt most).

## 10. Risks

| Risk | Mitigation |
|---|---|
| Edit-tool reliability is the hard 20% (Claude Code's moat is tuned prompts + edit ergonomics) | benchmark-driven dev loop; steal claw-code's Claude-Code-shaped tool specs; measure edit failure rate explicitly |
| Model quality ≠ harness quality — chela can't fix a weak model | keep provider routing; harness is judged at same-model parity vs Claude Code |
| Scope creep back to thclaws-style monolith | LOC budget in CI; MCP-first law; PARITY.md gaps triaged, not auto-adopted |
| Stall root cause unknown (may reproduce in chela) | Phase 1 diagnosis via benchmark replay BEFORE writing kernel code (INVESTIGATE-FIRST) |
| Prompt-cache economics | append-only prefix discipline in context crate from v0 |
| **Provider auth extraction = highest unknown** (codex R2 issue 5): claude-sub/codex-sub ToS/legal fragility, credential isolation across agents, rate limits, account lockout, token-refresh failure modes | ~~reuse thclaws' production-proven auth code unchanged (dev-thclaws runs on it today — risk is bounded, not novel)~~ → **CORRECTED per F1: reuse claw-code's native OAuth PKCE machinery (`runtime/oauth.rs`), which is Claude Code's own flow shape. thclaws' claude-sub is a Claude Code subprocess wrapper and is not vendored** — so the "production-proven, bounded" framing no longer applies and the risk is genuinely novel for chela; negative-path coverage is AC4; per-agent credential isolation (one store per `$CHELA_HOME`, 0600) lands in M1; refresh + backoff telemetry from v0; **exit gate:** if claude-sub auth proves fragile in v0, fall back to API-key billing (vendor thclaws `providers/anthropic.rs` at that point only) and escalate the cost decision to นุด. ToS posture = นุด decision, flagged before v0 build |
| Kernel policies block legitimate recovery | override + audit model in §4.3 (fail-mode per class, logged overrides, recovery path per policy) |

## 11. Decisions & Open Questions

**Post-Phase-0 decisions (นุด 2026-07-24 morning):**
- **ToS posture: (a) subscription auth** for v0 providers — same mechanism as production
  dev-thclaws today; exposure acknowledged as pre-existing, accepted by นุด.
- **Window-5 executor: (b) restart deferred** until Plan B (v0 kernel) is approved.


| # | Question | Status (นุด 2026-07-24) |
|---|---|---|
| 1 | License | ✅ MIT OR Apache-2.0 dual; repo **private first**, open-source later when ready |
| 2 | claw-code: vendor vs upstream | ✅ **vendor-pin** confirmed by นุด (both sources: claw-code + thclaws, per-crate split) |
| 3 | v0 provider | ✅ **claude-sub** — enables same-model parity benchmark vs Claude Code |
| 4 | Benchmark task list | ✅ approved — PSak drafts 15 from dev-task history, นุด approves before build starts |

### 11.1 Q2 explained — vendor vs upstream

Two ways to consume claw-code's Rust crates:

- **Vendor (fork-freeze):** copy the crates into `chela/` at a pinned commit SHA, then
  evolve them freely as our own code. Upstream changes are cherry-picked manually only
  when we want them. + Full freedom to slim/diverge (policy engine, state machine are
  chela-only), no coordination overhead, works with a private repo. − We stop getting
  upstream fixes automatically.
- **Depend + contribute upstream:** keep claw-code as a git dependency; improvements we
  need are sent as PRs to instructkr's repo. + Shared maintenance, community goodwill.
  − Their goal (Claude Code parity archive) ≠ our goal (lean divergent kernel); every
  divergence needs upstream buy-in or a patch layer; a private chela repo depending on
  a fast-moving public repo adds breakage risk.

**PSak recommendation: vendor-pin** — endorsed by devlead-codex R2 with governance
added (issue 3):

- Vendored snapshot at pinned SHA under `vendor/` with `NOTICE` + `LICENSE` +
  `PATCHES.md` (every local modification logged: date, file, why).
- Copied crates are **immediately renamed and owned by chela** (`chela-tools`, not
  `clawcode-tools`) — no ambiguous half-fork state.
- **Scheduled upstream review:** monthly diff against upstream HEAD — cherry-pick
  security/correctness fixes, log the review in `PATCHES.md` even when nothing is
  taken. Prevents the untracked-fork-with-stale-fixes failure mode.
- Revisit upstream contribution after open-sourcing (decision 1).

## 12. Non-Goals

- Channel integrations (Telegram/Discord/etc.) — openclaw gateway's job, forever
- GUI/desktop app — not before v4, and only as a transport client
- Media generation, SSO, multi-tenant — never in kernel; MCP servers if ever needed
- Replacing soul-orchestra identity/score system — chela is the runtime under it

---

## 13. Review Log

| Round | Reviewer | Verdict | Notes |
|---|---|---|---|
| R2 | devlead-codex | REVISE (6 issues) | 1: lean law gameable → per-crate budgets + counted scope + MCP-only list (§4); 2: ARI too thin → event schema + lifecycle semantics (§7); 3: vendor-pin needs governance → PATCHES.md + rename + monthly upstream review (§11.1); 4: exit criteria unmeasurable → measurement protocol (§8.1); 5: missing auth-extraction risk → added w/ exit gate (§10); 6: missing policy override/audit model → added (§4.3) |
| R3 | devlead-codex | **APPROVE** | all 6 R2 issues confirmed addressed. Non-blocking note: binary budget moved 20K→25K — acceptable with explicit per-crate budgets, but "leaner than thclaws" stays the governing target and **CI LOC enforcement must land in the first scaffold PR** |

## 14. Session search (chela#996)

`chela sessions search|show` is a read-only operator path over the existing `messages_fts`
index. It does not call `open_or_create`, `resume_latest` or `init_db`.

**Invariant SEARCH-SCOPE / CLEAN-PARSE / NO-NEW-EXPOSURE:**

1. **Scope.** Hits and transcripts are limited to sessions whose `cwd` is the same
   directory as the invoking process (`current_dir`, or the same path after
   canonicalization, so `/tmp` and `/private/tmp` match), unless the operator passes
   `--all-cwd`. `show` of a session from another directory without `--all-cwd` is refused.
2. **Clean parse.** No user query reaches `MATCH` unquoted unless `--raw` is given. Default
   mode wraps every whitespace-separated term as an FTS5 string. A `--raw` SQLite error
   becomes `invalid search query (FTS5 syntax); see --help` with exit 1. The SQLite detail
   and the query text are never echoed, because SQLite can quote a fragment of the input that
   no longer matches the redactor. Never a panic, never the SQL text.
3. **No new exposure.** The database is opened with `SQLITE_OPEN_READ_ONLY` and is not
   created when missing. The command writes no file, row, log, event or telemetry. Printed
   ids, cwd, snippets and messages go through `SecretRedactor::one_line_safe` /
   `display_safe` (registered secrets when they load without writing, otherwise the
   pattern-only scrub), so control, bidi and credential-shaped text do not reach the
   terminal. Search snippets come from the row's `plain_text`, windowed by the CLI to
   24 whitespace-separated tokens after redaction, so the bound is measured on the
   printed text. `show` without `--full` keeps each message to 2 KiB on a char boundary
   without splitting a redaction marker.

**Accepted SQLite behaviour (review S1):** when a live writer is present, SQLite may rewrite
the `-shm` content during an in-place read; that is expected SQLite behaviour, not a store
write by `chela sessions`.

## Orchestrator mode and legacy couplings (I4)

`orchestrate --no-commands` sets `CHELA_NO_COMMANDS` for its process tree. Each child keeps
only the tools in `chela_tools::COMMAND_FREE_TOOLS`, after MCP names are added, and its
executor refuses any other name; configured verify commands are dropped. It is an allow-list,
so a new tool is denied until classified. `agent/` children are covered: `claude` runs with
`--tools ""` and calls chela's executor. Foreign workers cannot be limited, so the
combination is refused. The driver and each child also refuse a work folder that overlaps the
chela home, `~/.chela`, `$CLAUDE_CONFIG_DIR` or `~/.claude`, or the target of a symlink
directly in one of them (`protected_folder.rs`; driver exit 12, code
`protected_work_folder`), because a job's files there would change what a later start
runs. Any value of `CHELA_NO_COMMANDS`, even empty, means on.

Every `claude` that chela's `agent/` provider or login check starts gets
`--setting-sources user`: the work folder's `.claude/settings.json` and `settings.local.json`
are never loaded, while the user's own sign-in and proxy settings still apply. A `claude`
without the flag fails with a message to update it; it is never run without the flag. Foreign
workers (`exec-claude`, named) are not changed by this.

The guarded epic files contain no task-state, soul-orchestra, or ping-reply logic
of their own. The `i4_no_legacy_coupling` test checks literal strings, including
comments, in the ledger, mail, supervisor, worker, gate, execution-kind, and
CLI files it lists and their submodule directories. Files under `tests/` are excluded.
It also bans the tokens `LegacyRoots::Include`, `task_state_root: Some` and
`ping_reply_root: Some` in non-test `supervisor_cli.rs` (skipping only each
`#[cfg(test)]` module's own block), and `task_state_root: Some` / `ping_reply_root: Some`
in the named `main.rs` functions `resolve_startup_confinement`, `build_subagent_context`,
`subagent_ceiling` and `foreign_supervisor_ceiling`; `supervisor_subagent_context` is
scanned for all three tokens.

Both `chela supervisor run` worker paths select `LegacyRoots::Exclude`: neither creates
`$HOME/.task-state` or its `ping-reply` mailbox, and in-process workers receive
neither root. In-process supervisor startup inside a rendered subagent carrying
a legacy task-state grant is intentionally refused. Ordinary one-shot and
interactive startup still select `LegacyRoots::Include` and retain both roots.
The rendered ledger-worker child also starts in `LegacyRoots::Exclude`, selected by its
`ledger-` parent call id. The foreign
exec-claude launcher removes both grant variables but does not isolate the
child's `HOME`. `chela tasks` touches neither root.
The harness's own git and tmux children drop the grant too (`scrub_grant_std`), and the agent-sdk `claude` child drops every `CHELA_*` variable.

No compatibility adapter ships. The existing integrations are:

- `chela-tools/src/lib.rs`: exposes the reply and task-state tools and wires their dispatch.
- `chela-kernel/src/callback.rs`: validates and delivers delegation replies through the mailbox.
- `chela/src/main.rs`: sets up session roots, wires reply delivery, and names the soul-orchestra model registry in `--help`.
- `chela-tools/src/file_ops.rs`: establishes and stores separate task-state and reply mailbox roots.
- `chela-tools/src/await_reply.rs`: waits for replies in the caller's mailbox scope.
- `chela-kernel/src/conversation.rs`: handles task-state tool calls and delegation context.
- `chela-kernel/src/capability.rs`: renders the existing task-state and mailbox grant roots.
- `chela-context/src/delegation.rs`: parses delegation messages and their reply paths.
- `chela-tools/src/agents.rs`: opens and manages scoped reply mailbox directories.
- `chela-transport/src/text.rs`: renders task-state tool activity without collapsing it into other tool runs.

Other inventory hits are outside the guarded modules too:

- `chela-providers/src/model_registry.rs`: looks for `soul-orchestra/models.lastgood.yaml` as the default model registry.
- `chela-providers/src/provider.rs`: notes soul-orchestra compatibility in provider detection.
- `chela-context/src/render.rs`: describes rendering task-state tool acknowledgements.
- `chela-orchestrate/src/continue_session.rs`: describes passing a task-state digest in handoff context.
- `chela-policy/src/lib.rs`: refers to task-state tools in a policy prompt.
- `chela-context/src/session.rs`: has a task-state test fixture only.
