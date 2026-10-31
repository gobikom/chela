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
paired deltas arm1 − arm2 (harness gap) and arm2 − arm3 (model gap). A delta compares only the
reps where both arms have a counted run, and prints that n. Skipped and errored runs are left
out of the counts but shown per arm. Cost shows `-` when no run reported one.
`--max-runs` must cover tasks × arms × reps, or the campaign aborts before the first run.

**The report does not check fairness yet** (chela#777). It does not check that the arms agree
on caps, models and binaries, or that no run was weakened (a crash, partial metrics, a stall,
no sandbox). Until that ships, `report.py` over two or more arms exits non-zero unless
`--allow-unfair` is given, and every report starts with an UNVERIFIED banner. Do not publish
its comparisons.

`bench/validate_stream.py <file>` checks a chela stream-json log against the event schema.

## History

The 2026-08-08 results measured Claude Code through chela's `agent/` (Agent SDK) route. They
are not a native chela baseline.
