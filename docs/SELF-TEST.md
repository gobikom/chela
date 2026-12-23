# `chela --self-test`

Post-deploy smoke test (chela#545, part 1). Run it against a freshly built binary before
switching it in:

```bash
chela.new --self-test || { echo "SMOKE FAIL"; exit 1; }
```

```text
chela --self-test [--model <id>] [--json]
```

Provider, model and credentials come from the usual config and environment (`CHELA_MODEL`,
`ANTHROPIC_API_KEY`, …). Two optional flags, in any order, each at most once (chela#383):

- `--model <id>` tests that model instead of the configured one. It is resolved exactly like
  `--model` on a normal run (same prefix handling, `agent/` detection), and the one resolved id
  drives the credential check, the runtime, the `/model` check and the report. The id is
  printable ASCII, 1–128 bytes, and does not start with `-`. Model-registry aliases are not
  expanded (a normal run expands them). Its provider's credential must be available (for a key
  passed by an app: as the provider's usual environment variable); with none the run fails at
  startup before any request is made. `agent/` models stay refused, and so do the subscription
  providers `chatgpt-codex/…` and `grok-sub/…`: their credential is a file under `HOME` or
  `CHELA_HOME` that a run would import or refresh outside the scratch directory, so they fail
  with reason `unsupported_model` before any runtime is built. Such a model can still be
  tested by setting `CHELA_MODEL`, as before.
- `--json` also prints one JSON object on stdout (below). The stderr lines are unchanged.

Anything else (an unknown argument, a repeated flag, a missing or invalid model id) is a usage
error, exit `10`. A bare `--self-test` behaves as before, with one exception: the credential
check now uses the resolved model id, so a configured model with a `chela/` prefix
(`CHELA_MODEL=chela/glm-5.2`) is checked against its own provider's key (`GLM_API_KEY`) instead
of the Anthropic one, and `chela/agent/…` is refused as an `agent/` model.

## Checks

| Check | Passes when |
|-------|-------------|
| `/model` | the `/model` output's first line is `Current: <configured model>` (same helper as the REPL command), read from the client's **active** model with no fallback name — so a runtime that came up on a different model, or with none, fails (chela#626). It does not probe the live provider |
| `/status` | the `/status` output has the `MCP` line (same renderer as the REPL command) **and** the runtime reports 0 connected MCP servers — the self-test allowlist is empty, so any connected server fails (chela#626) |
| `echo task` | a task asking the model to `echo test` yields a `bash` tool call, no tool result is an error, and a result's `stdout` has a line that is exactly `test` |

## Exit codes and output

- `0` — every check passed. `1` — any check failed, the provider was unavailable, startup
  failed, or the run timed out (a panic in the run is reported as `worker panicked`, not as a timeout). A usage error (extra arguments) is `10`, like any other
  argument error.
- One line per check on **stderr**: `self-test: PASS <check>` or `self-test: FAIL <check>: <detail>`,
  then `self-test: OK` / `self-test: FAILED`. Without `--json` the echo task's progress output may also appear on stdout; only stderr is part of the contract.
- No credential for the configured model → `FAIL startup: provider unavailable (…)`, not a hang.
- Any other startup failure names its cause: `FAIL startup: runtime init failed (exit code N): [<code>] <message>` — for example `[provider_init] ANTHROPIC_BASE_URL rejected: …` (chela#626).

## `--json`

With `--json`, file descriptor 1 is pointed at `/dev/null` for the whole run (the echo turn and its
`bash` child write their progress there) and the original stdout receives exactly one line after
the run, also after a timeout:

```json
{"latency_ms":812,"model":"claude-opus-5","ok":true,"provider":"anthropic","reason":null}
```

The keys are printed in this (alphabetical) order; consumers should not depend on it.

| Field | Value |
|-------|-------|
| `ok` | `true` only when every check passed (same as exit `0`) |
| `model` | the resolved model id, or `null` before it is known or when it is not plain printable ASCII |
| `provider` | the provider label (`anthropic`, `openai`, `zai`, `codex`, `grok`, `deepseek`, `opencode`), or `null` before the model is known and for `agent/` models |
| `reason` | `null` on a pass, else one fixed code from the table below |
| `latency_ms` | wall time of the echo turn in milliseconds, or `null` when the turn did not finish (startup failure, timeout) |

`reason` is a fixed word, never a message, provider response text, path, environment value or
credential; the detail stays on stderr as before.

| `reason` | Meaning |
|----------|---------|
| `provider_auth`, `credential_unreadable`, `provider_unreachable` | startup credential failure, the code `classify_auth_failure` gives (the same one in `FAIL startup: provider unavailable (<code>)`) |
| `config` | the config could not be loaded |
| `runtime_init` | the runtime failed to start |
| `unsupported_model` | an `agent/` model, or a `chatgpt-codex/` / `grok-sub/` model given with `--model` |
| `scratch` | the scratch directory could not be created |
| `check_failed:model`, `check_failed:status`, `check_failed:echo` | that check failed (the first failing check names it) |
| `timeout` | the 25 s limit was hit |
| `worker_failed` | the worker panicked or ran no check |

If stdout cannot be guarded (no `/dev/null`, no spare descriptor) the run refuses with
`FAIL startup: cannot keep stdout clean for --json`, exit `1`, and prints no object.

## Time limit

The whole run is cut off after 25 s (`TIMEOUT` in `crates/chela/src/self_test.rs`) and reported
as `FAIL self-test: timed out after 25s`. Results are collected as each check finishes, so
the report still lists every check that completed before the limit (chela#626). Nothing is
printed until the run ends or times out. The model gets at most 4 loop iterations, so a
model that keeps retrying refused calls ends the echo check instead of the whole budget.

Observation, not a contract: on the ops host (glm-5.3 through the headroom proxy,
2026-09-29) six runs took 4.4–13.5 s. A deploy gate should still retry once on failure.

## Side effects

No session, MCP or content-store state outlives the process, with the exceptions listed below:

- no session is persisted (`persist: false`);
- **no MCP server is connected** (`--mcp none` semantics), so `/status` reports `0 servers` and
  nothing can be written to an MCP server — the `/status` check fails if any server connected,
  and does not probe whether the configured servers are reachable;
- the scratch directory is created `0700`;
- the trusted root and the content store are redirected into a scratch directory under the OS
  temp dir, and `CHELA_EVENT_LOG` is ignored; the directory is removed on exit;
- the working directory is that scratch directory, so project-scope config and skills are not
  loaded — user-scope config and credentials are (but not the user-scope `CLAUDE.md`, below).

Exceptions and limits:

- The echo task runs the **real `bash` tool**, but only for the probe (chela#625):
  - the model is offered `bash` and nothing else (no skill tool, no MCP tools);
  - `SelfTestPolicy` denies every call except `bash` running `echo test` (surrounding
    whitespace ignored). It is the outermost policy layer, so no policy override
    (`CHELA_POLICY_OVERRIDE`, signed config overrides) can lift its denial;
  - a refused call fails the echo check, and the failure names the refusal;
  - `agent/` models (also written `chela/agent/…`) are refused at startup
    (`FAIL startup: agent/ models are not supported`): they run tools inside the Claude Code
    subprocess, where the policy cannot gate them;
  - operator PreToolUse/PostToolUse hooks from user-scope config stay active around the
    allowed `echo test` call (the model cannot choose what they run).
  Model-supplied text in failure details is clipped (200 characters; 80 in a denial reason,
  which is also escaped so it cannot forge report lines).
- Instruction files (`CLAUDE.md`, `.claude/CLAUDE.md`, `CLAUDE.local.md`,
  `.claude/instructions.md`, `AGENTS.md`) are read from the scratch directory **only**, never
  from its parents, skill discovery is skipped, and the `git status`/`git diff` snapshot is
  not taken (a repo planted in a parent, e.g. `/tmp/.git`, would otherwise put its branch,
  untracked file names and diff hunks in the prompt) (chela#629). The scratch dir sits under the
  OS temp dir (world-writable `/tmp` by default), so without this anyone who can write `/tmp`
  could add text to the self-test's system prompt. User-scope instructions
  (`~/.claude/CLAUDE.md`, or `$CLAUDE_CONFIG_HOME/CLAUDE.md`) are **not** loaded either
  (chela#1192 K6): the self-test reads cwd instruction files only, so its prompt does not depend
  on the operator's own file. The probe therefore runs without the user-scope instructions the
  real agent would see; that is accepted, since it checks the provider path, not the prompt. Covered by
  `instruction_files_in_scratch_parents_never_reach_the_system_prompt`,
  `a_git_repo_in_the_scratch_parent_…` and `a_skill_in_the_scratch_parent_…`
  (`crates/chela/tests/self_test_exit.rs`). `TMPDIR` on a private directory is no longer
  needed for this, but remains good hygiene.
- Startup can still refresh an OAuth/Codex token under `CHELA_HOME`, and user-scope hooks and
  config run.
- If the run times out, the abandoned worker (and any `bash` child) is not killed before the
  scratch directory is removed; it dies with the process, but a child can be orphaned.
- The scratch directory is not removed if the process is killed by a signal.
- A startup failure that emitted no fatal `error` event would read `… (exit code N): cause
  unknown`. Every `build_runtime` failure path emits one today (chela#626).

## Deploy gate (ops host)

Part 2 of #545 lives in gobikom/ops, not in this repository: `bin/chela-deploy`, started by
`safe-merge` after every merged gobikom/chela PR (gobikom/ops#112). In short:

1. fetch `main` into its own cache repo, check that it contains the merged commit, and
   `cargo build --release --locked` it in a clean worktree;
2. run `--self-test` against the agent fleet's provider wiring (glm-5.3 through the headroom
   proxy), retrying once;
3. on PASS: back up the current `~/ops/bin/chela`, swap the new one in atomically, check its
   `--version`, and roll back if it is broken. On FAIL the running binary is left untouched.

Every outcome is logged (`~/ops/logs/chela-deploy.log`, syslog tag `chela-deploy`), recorded in
`~/ops/state/chela-deploy.status`, and failures are sent to Telegram. Agents already running
keep the old binary until they respawn.

A provider outage fails the self-test the same way a broken binary does. On 2026-09-29 the
first live run refused to install because the GLM 5-hour quota was exhausted (HTTP 429, code
1308). That was the correct outcome, but the alert does not yet say the cause was the provider.
To deploy while the fleet's provider is down, run the same steps by hand with another model:
`CHELA_MODEL=… chela --self-test` on the built binary, then install it with a backup.
