# chela bench

Benchmark harness (Plan A T4, design §8.1). Caps and isolation are enforced in code: required
flags, no retries, disposable cred-scrubbed workdirs inside a bwrap sandbox (the OS-sandbox
issue #3 is closed), a verify_cmd allowlist and 600 s stall detection. Tasks live in tasks/.

**Verifiers.** `run.py` grades s3, b4 and f1 with the AST verifiers (tree-sitter, `verify_ast/`, design in
`DESIGN-ast-verifiers.md`) and the other tasks with the regex verifiers in `verify/`.
`python3 -m verify_ast.compare` runs regex vs AST over every case, every disagreement explained in
`verify_ast/explained.toml`. Remaining: the removal of the regex verifiers once that is decided.

**CI (B44, chela#1122, #1127, #1096).** `.github/workflows/bench.yml` runs on a PR or a push to main that touches
`bench/**`, `ci/**`, `scripts/**`, `tools/**` or `.github/workflows/**` (`test_b31` scans the last four for `report.py`
callers), on `[self-hosted, goko]`. Three steps: install gate dependencies (PyYAML is pip-installed, hash-pinned, only when
the runner lacks it; there is no pip install of the AST wheels), `BENCH_REQUIRE_BWRAP=1 BENCH_MAX_SKIPS=0 python3 -m pytest bench -q -rs -p no:cacheprovider --durations=25`
(the bwrap tests must run, and any skip fails the session: `bench/conftest.py` reads `BENCH_MAX_SKIPS`; unset, a local
run is unaffected), and `cd bench && python3 -m verify_ast.compare` (exit 1 on an unexplained or stale disagreement or
an empty result; there is no floor on the case count). The AST wheels are pinned for linux aarch64 (Colima VM) and linux
x86_64 (the runner); see `vendor-wheels/README.md`.

**Required check.** A path-filtered workflow cannot be a required branch-protection check (a PR that does not touch
those paths never gets a run). A red `bench` run does not block a merge by itself: whoever merges a PR that triggered it
must check that the `bench` check is green.

## Arms

Every arm gets a byte-identical prompt, fixture and task timeout. The fair arms share the
sandbox layout and turn cap; the Codex CLI has no turn cap.

| arm | harness | model | env_pass (names only) |
|---|---|---|---|
| `claude-code` | Claude Code `-p` | claude-sonnet-5-5 | ANTHROPIC_API_KEY |
| `chela-native` | pinned chela build | claude-sonnet-5-5 | ANTHROPIC_API_KEY |
| `chela-glm` | pinned chela build | glm-5.3 | GLM_API_KEY, GLM_BASE_URL |
| `claude-code-glm` | Claude Code `-p` | glm-5.3 | ANTHROPIC_BASE_URL, ANTHROPIC_AUTH_TOKEN |
| `chela-agent-sdk` | chela `agent/` route | agent/claude-sonnet-5 | (subscription creds, not a baseline arm) |
| `chela-codex` | pinned chela build | chatgpt-codex/gpt-6.2-sol | (subscription OAuth, paired arm) |
| `codex-sol` | codex CLI, `-m gpt-6.2-sol` | gpt-6.2-sol | (subscription OAuth, paired arm) |
| `chela-openai` | pinned chela build | gpt-6.1-terra | OPENAI_API_KEY |
| `codex-openai` | codex CLI, `exec --json -m gpt-6.1-terra` | gpt-6.1-terra | OPENAI_API_KEY (as CODEX_API_KEY in the child) |

**OpenAI API-key pair.** Same prompt, fixture, timeout and scope rules as the OAuth pair.
Both require bwrap; `--no-sandbox` is refused. `chela-openai` needs `--chela-bin` and uses
chela's builtin OpenAI pricing. `codex-openai` uses the `codex-sol` sandbox flags and starts
with an empty, writable `CODEX_HOME` in the sandbox's tmpfs. No login file or operator `~/.codex`
is mounted. Codex 0.180.0's local-exec auth diagnostic names `CODEX_API_KEY`; only its child
receives the renamed copy of the same `OPENAI_API_KEY`. The driver redacts both names' values.
Another process running as your user on the host can read the key from the harness's environment,
and so can a command that the model runs inside the sandbox. Use a key made for this campaign, with
its own budget limit at the provider, and delete it afterwards.
Run these arms only on a machine or VM you use alone. A system-wide Codex config under
`/etc/codex` is visible in the sandbox, so use a machine without one.
Run this pair separately from the OAuth and fair arms. The reporter selects the API-key pair
for an API-key-only file, labels the delta a harness gap and marks Codex cost as an estimate.

**Paired arms** (`PAIRED_ARMS`: `chela-codex`, `codex-sol`) run the same model through two
harnesses, so a gap between them is a harness gap. They are not in `FAIR_ARMS`: codex has no
turn cap, no env_pass and no stream parser. Both authenticate with subscription OAuth, no API key.
- `chela-codex` needs `--chela-bin` like the other chela arms. Each run gets a private staged
  auth dir (mode 0700): only `default.json` is copied from `$CHELA_HOME/codex-auth` (default
  `~/.chela/codex-auth`), the stage is bound read-write at `~/.chela/codex-auth` inside the
  sandbox, and the real store is never bound. After the run the file is written back only if it
  still parses as a valid auth file (so a token refresh survives), then the stage is removed.
  Log in once with chela on the host first. `~/.codex` is not bound.
- `codex-sol` stages `auth.json` only (no `config.toml`, so the operator's MCP/profile config is
  not exposed) into a private dir bound at `~/.codex`; the codex CLI honours `CODEX_HOME`, and
  the default is `~/.codex`. Same write-back rule. Like `codex`, it is not an `ARM_META` arm:
  its JSONL usage is informational, so its record carries `model` set to the pair model,
  `metrics_unavailable: true`, `turn_cap: null` and `turn_cap_unsupported: true`, and the run
  prints a caveat that cost and token comparisons need chela-codex only.
- Preflight (in main, before any run): the auth file exists and parses, the identity probe works,
  and `CHELA_HOME` is absolute with no symlinked `codex-auth`. A failure stops the campaign.
- An auth failure during a run is infra (`infra_signature: "auth"`, `error: infra_error:auth`):
  excluded from the pass rate, and the arm stops after 2 in a row.
- A CLI usage error is infra too (`infra_signature: "harness_usage"`, `error:
  infra_error:harness_usage`): a codex or paired arm that exits nonzero with a small output (under
  4096 bytes, however long it ran) holding one of clap's line-start formats (`error: unexpected
  argument '`, `error: unrecognized subcommand '`, `error: invalid value '...' for '`, `Usage:
  codex`). It is decided after the scope check and verify: a run that changed any file other than
  the arm's own state dirs, or whose verify passed, is a counted run, never infra, and a scope
  violation or unreadable path clears an auth signature the same way. It is excluded like an auth
  record, and the arm stops after 1, since it repeats on every run; check the installed CLI
  version. The stop counts are `INFRA_STOP_AFTER` in run.py.
- `codex` and `codex-sol` run `codex exec ... -s workspace-write`: codex's own workspace-write
  sandbox, nested inside bwrap (codex-cli 0.172.0 removed `--full-auto`; checked against that
  version). It keeps tool commands offline, as `--full-auto` did, while the codex process itself
  still reaches the API; verified with codex-cli 0.172.0. `--no-sandbox` is refused for plain
  `codex` too, as defense in depth.
- `report.py` with no `--arms` uses the paired arms present when the file holds none of the
  default arms (it prints `arms chosen: ...` on stderr, and warns when one paired arm has no
  records); "no record matches --arms" never exits 0.
- Token values loaded from the auth files, and JWT-shaped strings, are redacted from records.
- `report.py` refuses a report mixing paired and fair arms unless `--allow-mixed` is given, and
  pair deltas are labelled order-insensitively.
- Turn cap: `CHELA_MAX_ITERATIONS` for chela-codex; `codex exec` has no cap flag.
- The model id is `gpt-6.2-sol`, chosen by the owner. chela passes the id through after the `chatgpt-codex/` prefix, but its price table does not list it, so chela-codex cost is expected to be unpriced: the record sets `cost_unpriced_expected` and the report shows `unpriced` in the cost cell (it is not a missing or weakened cost, and `$ per pass` leaves it out).
- `--no-sandbox` is refused for both, and for plain `codex` too, as defense in depth.

- **Empty config.** The sandbox HOME is an empty tmpfs. No arm binds `~/.claude.json`, a
  credentials file, user skills, MCP servers or plugins. Claude Code then reports no MCP servers
  and only its bundled skills. Network stays on so a local headroom proxy is reachable.
- **env_pass.** An arm reads its env vars from the operator's environment by NAME. A missing or
  empty one records `error: env_missing:<NAME>` and the harness never starts. Values never
  enter the result record.
- **Turn cap.** `--turn-cap` (default 80) maps to `--max-turns` for Claude Code and to
  `CHELA_MAX_ITERATIONS` for chela.
- **Pinned chela.** The chela arms need `--chela-bin`, a build of a release tag. The deployed
  `~/ops/bin/chela` is refused because it changes under a campaign.

## Metrics

Each record copies its metrics from the harness's own stream: Claude Code's final `result`
event, or chela's `process_end` event. `metrics_source` names that event. The fields are
tokens (input, output, cache_read, cache_creation), `cache_hit_pct`, `cost_usd`, `api_calls`,
`mcp_server_count`, `skill_count` and `model_reported`. chela's parent cost excludes
subagents, so their cost is kept apart in `subagent_cost_usd`. A missing source event sets
`metrics_missing: true` and leaves the fields out; it never writes 0.
`cache_hit_pct` is `null` when a run had no input tokens at all. A Claude Code record also
carries `permission_denials`, the count from its `result` event (see Permission policy below).

### Permission policy (chela#774)

The two families do not run under the same permission flag. The Claude Code arms pass
`--permission-mode acceptEdits` and the chela arms pass `--policy allow-all`. Under `-p`,
acceptEdits may deny Bash, so a Claude Code arm could be unable to run a task's tests. This has
not been confirmed live. Read `permission_denials` in the next campaign before you treat the CC
and chela arms as equal on tool access. `test_fair_arm_tail_flags_are_pinned_per_family` pins
both flags, so a change shows up in review.

## Campaign

```
python3 bench/run.py --tasks bench/tasks/batch1 --harness claude-code,chela-native,chela-glm \
  --reps 3 --max-runs 200 --chela-bin /path/to/chela-1.40.1 --out results/<date>/campaign.jsonl
python3 bench/report.py results/<date>/campaign.jsonl > results/<date>/report.md
```

Runs interleave in rep → task → arm order. Before each run, the load gate waits while the 1-min
load average is above `--load-max` (default 6.0). If it is still above after `--load-wait-max`
seconds, the run is recorded as `skipped: load`. Harnesses run under `nice` (`--nice`, default 10).
`report.py` prints pass counts per task and arm, per-arm wall time, tokens and cost, and the
paired deltas between each pair of neighbouring `--arms`. A pair is labelled harness gap or model gap
only when it differs in exactly one of the two (for example claude-code − chela-native). A delta compares only the
reps where both arms have a counted run, and prints that n. Skipped runs and runs that errored
before the harness ran are left out of the counts but shown per arm. Cost shows `-` when no run
reported one and `*` when some runs did not report a full cost (a missing subagent cost, partial
metrics, unpriced or usage-less calls, an incomplete stream); `$ per pass` uses only the runs
with a full cost. Wall statistics
over fewer runs than were counted say so ("(2 of 3 runs)"). Every record is validated (`passed`,
`task_id`, `rep`, `harness` and the numeric fields, which must be at most 10^15), and a bad one
stops the report with its file:line. A record with no `rep` (the files before November 2026) is
counted but never paired in a delta. An arm with no counted run stops the report; with
`--allow-mixed` it is warned about at the top and the exit is still non-zero. Exit 0 means a clean report was printed: not
MIXED and no `WARNING:` line. A report with `WARNING:` lines at the top (an incomplete campaign, a missing `campaign_end`,
legacy records, withheld or redacted fields) exits 4 and must be read. Runs whose diff was withheld or whose values were redacted are counted
in warnings at the top. Record text
is escaped, so Markdown in it (pipes, links, code, emphasis, HTML) renders literally.
`--max-runs` must cover tasks × arms × reps, or the campaign aborts before the first run.

**Cost cap.** `--max-cost-usd X` is required for either OpenAI API-key arm and optional for
other arms. It and `--run-reserve-usd` (default $0.60) must be finite and positive. The next
run starts only if the charged total plus the reserve fits. Measured chela cost
includes helpers. A run of an OpenAI API-key arm is charged at least `--run-reserve-usd`, even if
its known cost is lower. This leaves room for a billed call that the harness did not report, such
as one before a reconnect.
Missing or incomplete usage, a timeout or a crash charges the larger of the reserve and the cost
reported so far (`cost_reserve_charged_usd`) and stops the campaign. So do a chela error or retry
event (for example a cut-off stream), chela's stderr lines about a compaction, a provider warning or
clamped usage, a stderr that was not read in full, a helper agent in either arm, and any Codex event
or item that tokens alone do not price. Other stderr text is not judged. Set a budget limit at the
provider too: it is the only hard limit.
`spent_usd` is then what was charged to the cap: the real bill may be lower or higher. Check the
provider's usage page before you start the rest as a new campaign. Load skips and runs that
fail before the sandbox or harness process starts cost nothing and stop nothing; once that process
has started, the run is charged even if the harness inside it never ran.
A known run above the reserve raises it to that run's cost. The trailer includes `spent_usd`
and, if cut short by the budget, `stopped: "cost_cap"` or `"unknown_cost"` and exit 5.

Codex CLI usage has cached reads **inside** total input (the installed binary's Responses
schema nests `cached_tokens` under `input_tokens_details`, matching chela's Responses parser).
The `cost_estimated_usd` field charges the rest of input at the cache-write rate even if not all
of it was written, so the estimate can be high. If total input exceeds 272,000 tokens, totals
cannot rule out a long prompt, so the whole run uses the higher input, cache and output rates.
The OAuth Codex arm stays unpriced.

**Not a hard billing limit.** The cap is checked between runs; a single run can go past it.
The task timeout bounds wall time, and chela also has a turn cap. Codex has no turn cap.
An unknown-cost reserve is an accounting fallback, not a bound on the actual bill.
A run that starts a helper agent counts as unknown cost in either arm: a cut-off helper stream is not
visible in chela's parent stream. Reported cost cannot show calls the
harness never reported, or cache writes that chela's Chat Completions parser does not see, so the provider's
own budget limit is the last guard.

The driver stops before the first run, with a non-zero exit, in these cases:
- the task set is empty;
- two task files share an `id`;
- a task names or ships a path under a scope-exempt prefix (chela#779);
- bwrap is missing for a real arm;
- an `env_pass` value is set but shorter than 8 characters (it could not be redacted reliably),
  or is text of `run.py` itself (a key such as `attempted` could not be redacted from the
  records); the message names the var, never the value;
- the identity probe of a fair arm fails: the binary is unreadable, or `--version` exits non-zero
  or prints nothing. For any other arm a failed probe only prints a warning.

An infra failure of one run (OSError, ValueError, RuntimeError, subprocess error) is recorded as
`error: infra_error:...` with its traceback, and keeps whatever the run had measured (cost,
tokens, exit code). `run.py` sets `harness_started: true` as soon as the harness process is
spawned. When the record has it, or the harness exit code, `report.py` counts the run as a fail
flagged `error_after_harness_start` (a skip there is flagged `skipped_after_harness_start`);
otherwise it is excluded and its cost shows as "excluded cost". A record with an error or a skip
must have `passed: false`, or the report stops. A file the run left
unreadable fails the run (`UNREADABLE_AFTER_RUN`), never an infra error. Any other exception is
a driver bug and stops the campaign; run as a script, its message and traceback are printed
redacted and the exit is 1. The JSONL always ends with a `campaign_end` trailer, which
gives planned, attempted, counted, skipped and errored counts. `run.py` exits non-zero when no
run was counted (exit codes: see "Driver exit codes"). `report.py` warns when a file does not end with a trailer (also when a later
campaign was appended and killed) or fewer runs were attempted than planned. A row holding
`campaign_end` must be exactly that trailer (its seven keys, plus `aborted_at` and `error` together
when an exception ends it; a capped campaign also has `spent_usd` and, on a cost stop, `stopped`).
Counts must add up, agree with `complete` and match the rows since the previous trailer
in that file, counted as `run.py` counts them (skipped, else errored, else counted); anything
else stops the report with its file:line. Other readers of
the JSONL (`verify/regrade.py`) skip the trailer.

**Redaction.** The values of the `env_pass` vars are replaced with `<redacted>` in every record
field and nested key (event kinds), in every console line, exit message and traceback (argparse's
usage errors included), and in the `campaign_end` trailer; `redacted_env` names the vars. The record's own keys are never
rewritten. Redaction always runs on the full text before any cut: every place that clips
harness text (`model_reported` 80, `harness_error` 60, event kinds 64, `harness_version` 200,
the symlink target 120, and the `edit_diff` 20 KB, `error` 500, `traceback` 4000 caps) redacts
first. A string that starts or ends with at least 6 characters of a value loses that part too,
and a value inside a longer word is redacted (over-redaction is the safe side). A text that
still holds a value once whitespace is removed (split over lines) is withheld whole as
`<withheld: secret>`, and the record names it in `withheld_fields`. A watched file that holds a
value once whitespace is removed has its diff withheld (`edit_diff_withheld`). A **coverage
check** also runs: when fragments of a value, each at least 4 characters and in any order, are
found that together cover every character of it, the text is exposed. It applies to one text
(withheld as above), to the changed watched files taken together (every diff withheld, even
when one file was already withheld whole), and to the whole record, across all its fields (a
version line ending in the start of a value and a model field holding the rest). A record that
fails it, or still holds a value in any other way, is replaced by a bare `redaction_failed`
record (`task_id`, `harness`, `rep`, and the start and exit markers when they are a `true` and
integers). `report.py` never excludes a `redaction_failed` record without those markers: it is a
counted fail flagged `redaction_failed_start_unknown`. The check fails closed, so a record whose text happens to
cover a value (an `env_pass` URL quoted in a diff, say) is lost rather than written.

**Threat model.** Redaction protects against accidental and naively split leaks: contiguous
values, values split by whitespace, and fragments of at least 4 characters that together cover
a value. Deliberate encoding by a hostile harness (base64, reversal, shards under 4 characters,
or anything else computed from the value) is out of scope. The defence there is never giving a
bench run real production credentials.

After the scope check, the harness's scope-exempt dirs (`.sandbox-home/`, `.sandbox-root/`, `.codex/`, ...)
are deleted before verify runs, so a file planted there cannot satisfy a recursive verify. A
task may not name such a dir or anything under it in `allowed_edits`. When verify then fails,
`scope_exempt_removed_before_verify` records the dirs and the verify result, since the verify
may have depended on them. Only the arm state dirs are deleted: `__pycache__` and
`node_modules/.vitest-cache` are scope-exempt but stay (and are not inspected), so a recursive verify
can still read a file planted there.

Driver exit codes (`run.py`; rows and the `campaign_end` trailer are written before any of them):

| Code | Meaning |
|---|---|
| `0` | the campaign finished: every arm has a counted run and every planned run was attempted |
| `1` | a refusal before the first run, no run counted at all, or a crash (a driver bug; message printed redacted) |
| `5` | `EXIT_CAMPAIGN_INCOMPLETE`: an arm has no counted run, or the trailer says `complete: false` (an arm was auth- or usage-stopped); other arms' rows are kept |
| `130` | interrupted (KeyboardInterrupt) |

When an exception ends a campaign, the `campaign_end` trailer carries
`aborted_at` (`task/arm/rN`) and `error` (the exception class, never its message), and `report.py`
prints them in the incomplete-campaign warning. An arm in neither `ARM_META` nor the paired arms
(`codex`, `thclaws`; `dummy` is exempt; `chela-agent-sdk` is probed) gets a driver warning, not an error. `load_task` refuses a field of the wrong
type (`fixture`, `timeout_secs`, `prompt`, `verify_cmd`, `verify_script`) before any run starts.

**Fairness gate** (chela#777). `report.py` stops, with a non-zero exit, unless the
fair-comparison invariant holds for the counted runs of the reported arms, one arm included:
- all agree on `turn_cap` and `sandbox`, and the runs of one task agree on `task_timeout_secs`,
  `task_sha256` and `fixture_sha256`;
- within an arm, all agree on `harness_sha256`, `model` and `model_reported` (an absent key
  and a `null` one differ); a claude-code* or chela* run needs both model identities;
- stream lines (B26, chela#1103): what a non-JSON line means depends on the arm's declared stream
  (`STREAM_KIND` in `run.py`). A stream-json arm (claude-code*, chela*) counts every one (bar the B32 info lines, below) as a
  `stream_parse_errors` and keeps up to 3 redacted, clipped samples in `stream_parse_error_samples`
  (the archived chela-codex records hold only the count, so the 4-7 failing lines per run were not
  named before B32 and were not filtered). `codex-sol` runs `codex exec --json` (codex-cli 0.172.0): a line
  that opens `{` and does not parse is an error, other plain stdout lines are `stream_noise_lines`,
  information only. B34 (chela#1123): the harness's stderr is captured apart from stdout (`stderr=PIPE`, drained by a reader thread so neither stream can block the other; the same 8 MB cap, `stderr_truncated` when exceeded), so the stream parser sees stdout only. chela prints every `[tag]` diagnostic on stderr, so those lines arrive there now. Stderr is recorded as information only: `stderr_lines` (count of non-empty lines), `stderr_kinds` (the B32 bucketing below, over all non-warning lines: redacted, bidi and zero-width stripped, digits folded, 20 kinds plus `_other`; only the first 2000 non-warning lines are bucketed in detail, the rest count under `_other`), `stderr_warning_lines` and `stderr_warning_samples` (lines matching B32's warn/error/fail guard, at most 3 redacted samples: the first warning and the last two; not in `stderr_kinds`, so the kind counts plus `stderr_warning_lines` add up to `stderr_lines`). A stderr warning does not weaken a run: a non-zero exit, a missing event stream, a harness error, a timeout and a stall already do, and stderr warnings never weakened the codex arms (plain `codex` writes its whole progress transcript there). `report.py` weakens a run only for a malformed value (`stderr_lines=malformed`, `stderr_kinds=malformed`, `stderr_warning_lines=malformed`, `stderr_truncated=malformed`). The auth and usage-error signatures still read stderr (the tail of stdout and of stderr for auth; stdout plus stderr, under 4096 bytes together and neither truncated, for a usage error). Plain `codex` stdout stays unparsed; `codex_usage` and `stream_no_events` read stdout only. The B32 classifier below stays as the fallback for an info line that still lands on a chela-* stdout. Reader failures: any exception in the stderr reader is recorded as `stderr_read_error` (type name and errno) and the pipe is still drained to EOF; it weakens the run (`stderr_read_error=<type>`). If a background child still holds the pipe when the 2 s join ends, `stderr_incomplete` is set (information only: a detached child is common, so it does not weaken; the usage-error signature is skipped for such a run). `stderr_truncated` and `stderr_incomplete` are listed in a `Stderr notes` section of the report. The auth signature reads a rolling tail of the last 2000 bytes of stderr (not the capped first 8 MB), and from stdout the error-typed JSON events (type containing error or fail), plus the plain stdout tail only when stderr was empty: with stderr present, an agent's own result text (`HTTP 401`) never turns a task fail into `infra_error:auth`. A json or jsonl stream with no parsed event on stdout sets `stream_no_events` whatever stderr held, so a run that died with only stderr output is weakened. A `stderr_kinds` key that holds a folded secret fragment is counted under `_withheld` and a warning sample that does is replaced by the withheld marker (B32 round 2 protection, shared). B32 (chela#1123): on a chela-* arm only (claude-code* keeps the strict count), a non-JSON line `[tag] text` is `stream_info_lines`, information only, when the tag is in `INFO_TAGS` and the text fully matches one benign message shape in `INFO_SHAPES` (`run.py`; the shapes come from the print sites in `crates/`): `[skills] discovered N skills: ...` and `no filesystem skills; built-in fallback active: ...`; `[cost] no pricing for model=...; cost is reported as n/a` and `model=... pricing_source=...`; `[prompt] system prompt: N chars (~N tokens, N sections)` and `override loaded: '...' from ...`; `[compact] trigger=... occupancy N%: ... — N -> N est. tokens, exhausted=false, ratio=...` and `N → N tokens`. Everything else is still a parse error and weakens the run: any other text under those tags, every `[agents]` line, `[compact]` lines about a lossy summary or a fallback, `[chela]`, `[git]`, `[agent_sdk]`, a malformed tag (`[skills]` with no space, `[SKILLS] x`), a line holding `{"` (an event fused onto an info prefix), and JSON that does not parse. A second guard looks anywhere in the text for warn, error, fail, panic, fatal, exception, traceback, cannot, could not, unable, denied, timeout, abort, did not load, unavailable or must be; it wins over the allowlist (a false parse error only weakens a run, a false info line would hide a failure). A json or jsonl stream with no parsed event sets `stream_no_events` (B34). `stream_info_kinds` holds, per distinct kind (bidi and zero-width characters stripped first, then redacted, digits folded, first 40 chars; a key that still holds a digit-folded secret fragment of 8+ chars is counted under `_withheld`), a count and the first line as a redacted, clipped sample; at most 20 kinds, later new kinds count under `_other` (a flagged line never does). `report.py` weakens a run whose `stream_info_lines` is not a non-negative int, or whose `stream_info_kinds` is not `{count, sample}` entries adding up to it (`stream_info_lines=malformed` / `stream_info_kinds=malformed`). The Campaign A re-check in `test_b32.py` uses a synthetic fixture built from the sample lines; the rerun on the real `campA-*.jsonl` is pending. Plain `codex` declares no JSON stream and counts nothing: the plain `codex` arm no longer records `stream_parse_errors`, because its stdout is prose and every line would have counted as an error. A `codex-sol` run whose stream held no parseable event is weakened (`stream_no_events`), and a noise line holding `{"type"` counts as a parse error (an event interleaved with stderr). `verify_detail` keeps the redacted, clipped stdout and stderr of the AST verifier and of a `verify_script`. A `verify_script` runs through a small wrapper (`SCRIPT_WRAPPER` in `run.py`) that prints `VERDICT: accept` / `VERDICT: reject` for its exit 0 / 1, on a saved copy of stdout while fd 1 points at stderr (so a child process cannot break or forge the marker). Exit 0 / 1 without that marker (a bwrap or interpreter failure), or any other exit code, is `VERIFY_ERROR`, never a reject, and its `verify_detail` always starts `no verdict marker; exit code <rc>`. An uncaught exception is classified by where it came from: a failure caused by what the run left in the workdir rejects (exit 1): `FileNotFoundError`, `NotADirectoryError`, `IsADirectoryError` or `PermissionError` whose `filename` is under the cwd, `yaml.YAMLError`, `UnicodeDecodeError`, `RecursionError`. Everything else is `VERIFY_ERROR`: a missing executable (`subprocess`), a path outside the workdir, an error with no filename, an `ImportError`, a bug in the verifier. In a run with no sandbox, `verify_detail` keeps only the last output line (the exception class and message). A missing `verify_ast/` package, one with no `.py` file, or an unreadable source or wheel pin file fails the run (infra error); its error name is not hashed into `task_sha256`. `codex_usage` (sum of
  `turn.completed` usage) is information only, never `tokens`.
- `scope_exempt_changes` is a 20-entry sample; `scope_exempt_summary` counts every exempt change per
  category, and a truncated sample is not "unknown" when the summary names only categories exempt for
  the arm and adds up to `scope_exempt_count`. `scope_exempt_removed_before_verify` weakens a run while
  the exempt set is not accounted for that way, and also when a removed state dir held more than the
  sample cap (`EXEMPT_SAMPLE_MAX`, 20) of changes per `scope_exempt_summary`: the summary proves how the
  changes are categorised, not that verify did not need that much removed state (B29, chela#1112). A
  removed dir with no integer entry in the summary also keeps the flag. A removed dir at or under the cap, beside a larger one that was not removed, does not weaken the run. Since B41 `run.py` writes the record for a passing run too when a removed dir's summary entry is above the cap (it used to write it on a failure only), so a pass cannot read as if the removed state had been fully seen; a pass with every removed dir at or under the cap carries no record, as before. Records from before B41 load and are judged by the same rules.
- s3, b4 and f1 are graded by the AST verifiers (`verify_ast:` in the task YAML); f1 joined in B41 (#1122), when `compare.py` came to cover it. The regex `verify/check_*.py` files stay as the compare oracle.
- no run carries a weakening signal (a non-zero or unknown exit, a timeout or stall, partial or
  missing metrics, stream parse errors, no sandbox, a reported model that is not the configured
  one, an inconclusive verify, an error after the harness ran, a scope-exempt change that is
  not a by-product `run.py` declares for that arm or more changes counted than sampled, a skill
  on a chela arm, ...) or a record key `report.py` does not classify. The by-products (each
  arm's own state dirs, `__pycache__`, `node_modules/.vitest-cache`) are one definition in
  `scope_exempt.py`, which both scripts import. `test_record_key_scan_*` checks statically that
  every key `run.py` writes has a class; a write whose key it cannot read (a computed key, a
  `**` spread, a non-literal value, an alias of the record, a call that is handed it, `setattr`,
  the exception's `bench_partial_rec`) fails unless pinned in `NON_LITERAL_OK`, and a pinned entry
  that no longer occurs fails too. A `for` loop over a literal tuple of names is read as those
  names.

Agreement alone is not enough: present values are checked by type first, and a bad one stops
the report with its file:line (`turn_cap` a positive integer, `task_timeout_secs` a finite
positive number, the three hashes 64 lowercase hex digits, `sandbox` and `stream_data_complete`
booleans, `model`/`model_reported` non-empty strings, `harness_exit_code` and
`harness_reported_exit_code` integers, never booleans, `scope_exempt_changes` a list of distinct strings
and `scope_exempt_count` an integer no smaller than it, `scope_unreadable` a list of strings and
`scope_unreadable_count` an integer >= 0 and no smaller than its sample; `null` means unknown and weakens the run).
`scope_unreadable` (a sample of 5) and `scope_unreadable_count` are written when a path in the work
tree was unreadable both before and after the run: the scope check could not compare it, so the
run is recorded as weakened rather than failed (the unreadable path is not the agent's doing).
These two keys, like the scope check itself, are recorded only for tasks that declare
`allowed_edits`. A path unreadable only after the run still fails it (`UNREADABLE_AFTER_RUN`). `tree_hashes` also
records an empty directory as a `dir:empty` entry, so one the run created outside `allowed_edits`
is a `SCOPE_VIOLATION`, except an arm's own empty state directory (`.sandbox-tmp`, `.codex`, ...,
recorded without its trailing slash), which is scope-exempt like the files under it; an empty directory that gains or loses its files is not a change of its
own.
So do a duplicate key in one object, a bare `NaN`/`Infinity` and an integer past the JSON
parser's digit limit. `fixture_sha256` hashes every fixture file in full with its executable bits,
and every directory, empty ones included (the scope hashes read only the head of a file over
64 MiB); a fixture it
cannot hash (unreadable, or over 1 GiB) gets `null` and `fixture_hash_incomplete`.
`fixture_digest_version` (an integer, 2 today) names the algorithm that produced the digest: a row
with a digest and no version, or another version, is weakened, and one task's runs must agree on
it. A row with neither field is unchanged (`fixture_sha256` unknown).

The `WEAKENING` table in `report.py` lists every signal. `--allow-mixed` prints the report anyway
under a MIXED banner, with "Weakened runs", "Mixed arms" and "Shared keys that differ" sections
at the end. Do not publish a MIXED report's comparisons. Results files written before these keys
existed (no `turn_cap`, `task_sha256`, ...) only render with `--allow-mixed`.

`report.py` exit codes: `0` a clean report (no `WARNING:` line); `1` the report stopped (every refusal, with a message,
and an arm with no counted run even under `--allow-mixed`); `2` a command-line error; `3` a MIXED
report was printed under `--allow-mixed`; `4` a report that is not MIXED was printed with `WARNING:`
lines at the top. Precedence: 1 > 3 > 4 > 0. A script can tell a printed MIXED or warned report
from a clean one by the code, and from a refusal by the missing report.

Audit of the exit code 4 (B31, chela#1070): no caller in `ci/`, `.github/`, `scripts/` or `bench/` reads
`report.py`'s exit code (only prose in this README names the script), so the 0 -> 4 change broke nothing
in the repo. A script outside the repo that treated non-zero as failure sees 4 for a warned report: check
the code (`4` = printed with warnings) rather than non-zero.

Re-audit (B36, chela#1127): a grep of `bench/`, `scripts/`, `ci/` and `.github/` for `report.py` / `bench.report` finds
no caller that runs it or reads its exit code. The only hits are prose and comments (this README, `run.py`,
`scope_exempt.py`, `fixture_version.py`, the tests, and the docstring of a one-off phase-1 merge script, since removed with the stored campaign results).
Nothing is broken, so the exit codes are unchanged. A future CI step must test for `4` (warned report) explicitly.

B36 (chela#1127): after the harness has been waited for, `run.py` sends SIGKILL to its process group (`reap_group`; the
harness is started with `start_new_session=True`, so the group id is its pid), before the tree is hashed, so a child
left in that group cannot keep writing into the workdir after the hash. It then polls signal 0 on the group for up to
2 s until the group is gone; a group whose remaining members are all zombies (state `Z` in `/proc/<pid>/stat`, where
`/proc` exists) counts as dead. It refuses a pid <= 1 and our own group and never crashes. The timeout and stall kills
in the poll loop go through the same guard. Records:

- `killpg_reaped: true` (information only): SIGKILL reached live members, so the harness did leave a child behind.
- `killpg_error` (weakens the run): killpg failed (EPERM or another OSError) or the group was still alive after the
  wait (`group still alive after SIGKILL`). A child may still be writing, so the run is not a clean measurement.
  `report.py` lists both keys in a `Reap notes` section next to `Stderr notes`.

Residual risks, stated plainly. A child that left the group (`setsid`) is out of reach of killpg. For that,
`run.py` hashes the tree a second time right before verify starts and compares it with the scope-check hash: a
difference sets `tree_changed_after_hash` (up to 10 sanitised paths; `tree_changed_after_hash_count` holds the total)
and weakens the run. Escapees are detected only up to the start of verify; a write after that point is not seen. Under
bwrap, `--unshare-pid --die-with-parent` gives extra protection: the sandbox's pid namespace ends every process in it
when the sandbox exits. Also, if every group member is gone the pid could in theory be reused by an unrelated group
leader between `wait()` and `killpg`; the window is microseconds and the group id of a live harness cannot be
reused while any member lives.

Tests: `test_b36.py` starts a real detached grandchild (`sleep 30 &`) and proves it is gone, runs the real sandbox
(`NO_SANDBOX=False`, the real `tree_hashes` as a spy) on a tiny tree, and runs a sandboxed `sleep &` to check that
no process with its command line survives the run (an end-state check: bwrap's own pid namespace also ends it, so the
test cannot tell the two mechanisms apart, and the pid file is useless since the namespace hides host pids). Those two
tests need a working bwrap. Without one they skip with the first 200 characters of the probe's stderr as the reason;
`BENCH_REQUIRE_BWRAP=1` turns that skip into a failure, so a campaign host cannot lose them silently. Colima VM run:
`colima ssh -- bash -c 'cd <repo> && BENCH_REQUIRE_BWRAP=1 python3 -m pytest bench -q -p no:cacheprovider'`.

B36 (chela#1122): a `verify_script` whose script closes the saved stdout copy loses the `VERDICT:` marker. The wrapper now
prints `VERDICT-FALLBACK: accept|reject` on stderr in that case. Trust level: none. stderr is shared with the script and
every process it starts, so anyone can print that line. A run whose only marker is the fallback stays `VERIFY_ERROR`
(never a PASS, never a quiet reject); `verify_detail` (control and bidi characters stripped) gains `unauthenticated fallback marker on stderr: <word> (not
trusted)`, or `... disagrees with the exit code` when the word and the exit code differ, for a human reader. The AST
verifier cli has no saved fd (it prints the marker once, directly) and gets no fallback. The AST verifiers also read a
brace-less gate (`if (!canUseKv()) return ...;`) in s3 and b4, and a b4 `Promise.race` wrapped in a guard or a helper
is a conservative reject (the eval must be an unconditional direct statement of the try body).

B39 (chela#1132): the s3 and b4 guard condition must be exactly the negated health check `!canUseKv()` in BOTH the
regex and the AST verifiers (whitespace and redundant parentheses allowed). The positive test, `|| x`, `&& x`, a wrapping
call (`foo(canUseKv())`), `!!`, `?.()` and an argument are rejected: the task requires failing open on every outage,
so even `!canUseKv() && x` (open only when `x` holds) is wrong.

`report.py` also prints "Auth write-back and codex usage (information only)" when a counted run has
`auth_writeback` or `codex_usage`: per arm, how many runs wrote the refreshed login back
(`written` / `unchanged` / `rejected` / none) and the sum of the `turn.completed` usage of the runs that
reported all three counts for every turn. It is never `tokens`; only `codex-openai` uses it for an estimate. The `codex exec --json`
usage shape (`input_tokens`, `cached_input_tokens`, `output_tokens`, codex-cli 0.172.0) is not confirmed
against a live run in this repo (no recorded stream): an absent or odd value leaves the run unpriced and
unchanged, as before. For `codex-openai` it makes the cost unknown, which stops the campaign.

**`task_sha256` changed in B31 for `verify_ast:` tasks (s3, b4).** The digest now covers every file
under `verify_ast/` (by relative path, so the PyYAML pin and any data file count) instead of the `*.py`
file names and bytes only, so a `verify_ast:` task has a different `task_sha256` after B31 than before. Do
not compare or merge records from before and after B31 for those tasks (the fairness gate would report the
task identity as differing): re-run them. Campaign A (`bench/results/2026-11-26`, run at 7bfc6d6) is
pre-B31. Tasks with no `verify_ast` keep their digest (f1 had none until B41, see below). Also new: an oversize file (above `TREE_HASH_MAX`)
is hashed by head, size and mtime, and a loader failure of the AST verifier (a wheel that does not load,
PyYAML included) is `VERIFY_ERROR`, never a reject.

**`task_sha256` of f1 changed in B41.** f1 gained `verify_ast:` (and the `verify_ast/` digest covers the f1 checker), so a pre-B41 f1 record fails the fairness gate against a B41 one: re-run f1 rather than merge it.

**`task_sha256` of b5 changed (Refs #24).** `verify/check_b5.py` now judges an expression body
(`onSuccess: () => toast.success(..)`) by itself, not by the next block after it, and rejects
`false && toast.success()`. The digest covers the script, so do not merge b5 records from before and after.

**Open audit (chela#1070): which empty directories do the real arms create?** `tree_hashes` records an
empty directory as `dir:empty`, and one outside an arm's exempt prefixes is a `SCOPE_VIOLATION`; a
directory that gains only an exempt child (`d` -> `d/__pycache__`) also counts as changed since B31.
Nobody has run the real arms to list the empty directories they create (or that a fixture ships and the
arm fills with caches); that needs live quota, so it stays open. Until it is done, a surprising
SCOPE_VIOLATION naming a directory is evidence for the audit, not necessarily a task edit. B31 also
records FIFOs and sockets (`special:`) and a directory's permission bits (`rel/` entries, only when the
directory exists before and after) in the tree hash.

`bench/validate_stream.py <file>` checks a chela stream-json log against the event schema.
It knows the `plan` and `plan_step_status` events and the optional `tool_call.step_id` (chela#34):
closed status set, a revision that only rises, no open step at `turn_end`, and a `step_id` that names
a step of the latest `plan`. A stream without them is still valid. `bench/test_validate_plan.py` runs
it over the streams in `bench/stream-samples/` (`plan_events.jsonl`, `plan_step_events.jsonl`:
copies of the transport crate's golden streams, kept here so bench never reads `crates/`).

## History

The 2026-08-08 results measured Claude Code through chela's `agent/` (Agent SDK) route. They
are not a native chela baseline.

The fixtures and tasks were rebuilt as synthetic material in the `bench/synthetic-fixtures` change: an
invented app (Pebblenote) replaces the snapshots of a private product repository the suite was first
mined from, and the stored campaign results were removed with them. `bench/fixtures/README.md` describes
the fixtures; `bench/result-samples/README.md` describes the synthetic samples the tests read.

## Retired tasks

Retired for the public repo: six tasks were removed with their fixtures, verifiers, stored fix samples,
probe diffs and tests, because their fixtures still followed the structure of the private code the
suite was first mined from (structural similarity above 0.30 after renaming).

| Task | Kind | Reason |
|---|---|---|
| B1 `smoke-b1-checkpoint-empty` | bug-fix | fixture structurally derived from non-public code |
| B2 `smoke-b2-finally-disconnect` | bug-fix | same fixture as B1 |
| B3 `batch1-b3-checkpoint-env-scope` | bug-fix | fixture structurally derived from non-public code |
| B4 `batch1-b4-health-503-circuit-heal` | bug-fix | fixture structurally derived from non-public code |
| F1 `batch2-f1-smoke-401-reset` | feature | fixture structurally derived from non-public code |
| S3 `batch4-s3-rate-limiter-fail-open` | investigation | fixture structurally derived from non-public code |

B4, F1 and S3 were the only tasks graded by the tree-sitter (AST) verifiers. Their checkers
(`verify_ast/check_{b4,f1,s3}.py`), the case tables, `compare.py`, `explained.toml` and the probe diffs went
with them. The AST framework stays (`verify_ast/{cli,model,parse,_deps}.py`, the pinned wheels and
run.py's grading path), and `run.AST_TASKS` is empty until a new checker is added. Sections above
that describe the b4, f1 and s3 checkers are history.
