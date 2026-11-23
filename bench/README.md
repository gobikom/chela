# chela bench

Benchmark harness (Plan A T4, design §8.1). Caps and isolation are enforced in code: required
flags, no retries, disposable cred-scrubbed workdirs inside a bwrap sandbox (the OS-sandbox
issue #3 is closed), a verify_cmd allowlist and 600 s stall detection. Tasks live in tasks/.

## Arms

Every arm gets a byte-identical prompt, fixture, sandbox layout, task timeout and turn cap.
Per arm, only the harness binary, the model id and the NAMES of the env vars it reads differ.

| arm | harness | model | env_pass (names only) |
|---|---|---|---|
| `claude-code` | Claude Code `-p` | claude-sonnet-5-5 | ANTHROPIC_API_KEY |
| `chela-native` | pinned chela build | claude-sonnet-5-5 | ANTHROPIC_API_KEY |
| `chela-glm` | pinned chela build | glm-5.3 | GLM_API_KEY, GLM_BASE_URL |
| `claude-code-glm` | Claude Code `-p` | glm-5.3 | ANTHROPIC_BASE_URL, ANTHROPIC_AUTH_TOKEN |
| `chela-agent-sdk` | chela `agent/` route | agent/claude-sonnet-5 | (subscription creds, not a baseline arm) |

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
python3 bench/report.py results/<date>/campaign.jsonl --allow-unfair > results/<date>/report.md  # unverified until chela#777
```

Runs interleave in rep → task → arm order. Before each run, the load gate waits while the 1-min
load average is above `--load-max` (default 6.0). If it is still above after `--load-wait-max`
seconds, the run is recorded as `skipped: load`. Harnesses run under `nice` (`--nice`, default 10).
`report.py` prints pass counts per task and arm, per-arm wall time, tokens and cost, and the
paired deltas between each pair of neighbouring `--arms`. A pair is labelled harness gap or model gap
only when it differs in exactly one of the two (for example claude-code − chela-native). A delta compares only the
reps where both arms have a counted run, and prints that n. Skipped and errored runs are left
out of the counts but shown per arm. Cost shows `-` when no run reported one. Wall statistics
over fewer runs than were counted say so ("(2 of 3 runs)"). Every record is validated (`passed`,
`task_id`, `rep`, `harness` and the numeric fields, which must be at most 10^15), and a bad one
stops the report with its file:line. A record with no `rep` (the files before November 2026) is
counted but never paired in a delta. An arm with no counted run is warned about at the top and
makes the exit non-zero. Runs whose diff was withheld, whose values were redacted, or whose
verify failed after the exempt dirs were removed are counted in warnings at the top. Record text
is escaped, so Markdown in it (pipes, links, code, emphasis, HTML) renders literally.
`--max-runs` must cover tasks × arms × reps, or the campaign aborts before the first run.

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
tokens, exit code); `report.py` shows that cost as "excluded cost". A file the run left
unreadable fails the run (`UNREADABLE_AFTER_RUN`), never an infra error. Any other exception is
a driver bug and stops the campaign; run as a script, its message and traceback are printed
redacted and the exit is 1. The JSONL always ends with a `campaign_end` trailer, which
gives planned, attempted, counted, skipped and errored counts. `run.py` exits non-zero when no
run was counted. `report.py` warns when a file does not end with a trailer (also when a later
campaign was appended and killed) or fewer runs were attempted than planned. Other readers of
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
record (`task_id`, `harness`, `rep`). The check fails closed, so a record whose text happens to
cover a value (an `env_pass` URL quoted in a diff, say) is lost rather than written.

**Threat model.** Redaction protects against accidental and naively split leaks: contiguous
values, values split by whitespace, and fragments of at least 4 characters that together cover
a value. Deliberate encoding by a hostile harness (base64, reversal, shards under 4 characters,
or anything else computed from the value) is out of scope. The defence there is never giving a
bench run real production credentials.

After the scope check, the harness's scope-exempt dirs (`.sandbox-home/`, `.codex/`, ...)
are deleted before verify runs, so a file planted there cannot satisfy a recursive verify. A
task may not name such a dir or anything under it in `allowed_edits`. When verify then fails,
`scope_exempt_removed_before_verify` records the dirs and the verify result, since the verify
may have depended on them.

**The report does not check fairness yet** (chela#777). It does not check that the arms agree
on caps, models and binaries, or that no run was weakened (a crash, partial metrics, a stall,
no sandbox). Until that ships, `report.py` over two or more arms exits non-zero unless
`--allow-unfair` is given, and every report starts with an UNVERIFIED banner. Do not publish
its comparisons.

`bench/validate_stream.py <file>` checks a chela stream-json log against the event schema.

## History

The 2026-08-08 results measured Claude Code through chela's `agent/` (Agent SDK) route. They
are not a native chela baseline.
