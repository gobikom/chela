# `chela --self-test`

Post-deploy smoke test (chela#545, part 1). Run it against a freshly built binary before
switching it in:

```bash
chela.new --self-test || { echo "SMOKE FAIL"; exit 1; }
```

It takes no other arguments. Provider, model and credentials come from the usual config and
environment (`CHELA_MODEL`, `ANTHROPIC_API_KEY`, …).

## Checks

| Check | Passes when |
|-------|-------------|
| `/model` | the `/model` output has a `Current:` line (same helper as the REPL command) — a formatting smoke check, not a probe of the live provider |
| `/status` | the `/status` output has the `MCP` line (same renderer as the REPL command) — proves the line renders, not that any server is healthy |
| `echo task` | a task asking the model to `echo test` yields a `bash` tool call, no tool result is an error, and a result's `stdout` has a line that is exactly `test` |

## Exit codes and output

- `0` — every check passed. `1` — any check failed, the provider was unavailable, startup
  failed, or the run timed out (a panic in the run is reported as `worker panicked`, not as a timeout). A usage error (extra arguments) is `10`, like any other
  argument error.
- One line per check on **stderr**: `self-test: PASS <check>` or `self-test: FAIL <check>: <detail>`,
  then `self-test: OK` / `self-test: FAILED`. The echo task's progress output may also appear on stdout; only stderr is part of the contract.
- No credential for the configured model → `FAIL startup: provider unavailable (…)`, not a hang.

## Time limit

The whole run is cut off after 25 s (`TIMEOUT` in `crates/chela/src/self_test.rs`) and reported
as `FAIL self-test: timed out after 25s`.

## Side effects

No session, MCP or content-store state outlives the process, with the exceptions listed below:

- no session is persisted (`persist: false`);
- **no MCP server is connected** (`--mcp none` semantics), so `/status` reports `0 servers` and
  nothing can be written to an MCP server — the check proves the `MCP` line renders, not that
  the configured servers are reachable;
- the scratch directory is created `0700`;
- the trusted root and the content store are redirected into a scratch directory under the OS
  temp dir, and `CHELA_EVENT_LOG` is ignored; the directory is removed on exit;
- the working directory is that scratch directory, so project-scope config and skills are not
  loaded — user-scope config and credentials are.

Exceptions and limits:

- The echo task runs the **real `bash` tool under an allow-all policy**. The prompt is fixed, but
  bash is not sandboxed: a misbehaving model could run any command with your privileges. The
  scratch directory is only its working directory. Tool output quoted in failure details is
  clipped to 200 characters.
- Startup can still refresh an OAuth/Codex token under `CHELA_HOME`, and user-scope hooks and
  config run.
- If the run times out, the abandoned worker (and any `bash` child) is not killed before the
  scratch directory is removed; it dies with the process, but a child can be orphaned.
- The scratch directory is not removed if the process is killed by a signal.
- A startup failure that is not a config/credential problem is reported as
  `FAIL startup: runtime init failed (exit code N; …)` without the underlying cause.

## Not covered here

Part 2 of #545 — wiring this into safe-merge and the `~/ops/bin` rollback — lives on the ops
host, not in this repository.
