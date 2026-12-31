# Development

## Layout

- `crates/` — the workspace crates (budgets: `loc-budget.toml` plus optional per-PR raises in `loc-budget.d/`, the total ceiling being the sum of the per-crate caps; gate: `scripts/loc-gate.sh`):
  `chela` (the command line), `chela-tui` (terminal UI), `chela-kernel` (agent loop, system prompt, configuration),
  `chela-providers` (model providers), `chela-tools` (tools), `chela-policy` (policy engine), `chela-context`
  (sessions, usage, compaction), `chela-store` (storage), `chela-orchestrate` (session continuation,
  supervision, orchestration), `chela-hooks` (hooks), `chela-rpc` (MCP client), `chela-transport` (stream-json wire format)
- `bench/` — benchmark runner (`run.py`) and verifiers, see [bench/README.md](../bench/README.md); standards in
  [docs/EVAL-STANDARDS.md](EVAL-STANDARDS.md)
- `vendor/MANIFEST.md` + `NOTICE` + `PATCHES.md` — vendored-code governance (claw-code + thclaws pins)
- `CLAUDE.md` — chela-dev executor role for agent sessions in this repo
- Toolchain pin: `ci/rust-toolchain.version` (a bare version line, installed and exported as
  `RUSTUP_TOOLCHAIN` by `ci/provision-toolchain.sh`). It is deliberately not
  `rust-toolchain.toml`: chela-deploy (containment rule I9) refuses any tree carrying a
  `rust-toolchain*` file (chela#146). `tools/local-gates.sh`, `tools/prepush-fast.sh` and
  `.githooks/pre-commit` export `RUSTUP_TOOLCHAIN` from the pin when it is unset; a plain
  shell can run `export RUSTUP_TOOLCHAIN=$(cat ci/rust-toolchain.version)` or
  `cargo +$(cat ci/rust-toolchain.version)`.
- Hosted CI cache (`Swatinem/rust-cache`, `check-gates`, `check-test` and `linux-repeat-shard`): caches cargo plus the
  hosted `$CARGO_TARGET_DIR` through `cache-directories` (v2.9.3 joins an absolute `workspaces`
  target under the checkout, so the target cannot be a workspace target) and leaves `cache-bin`
  off. Only `check-gates` and `check-test` (part 1 only) on main write it (`save-if` is `github.ref == 'refs/heads/main'`, so PR
  runs never fill the quota); pull requests and `linux-repeat-shard` (restore only, `save-if: "false"`,
  same `shared-key`) restore it. No `if:` (guarded by `ci/test-runs-on-split.sh`, G7).
  Trade-off: the target dir is not pre-cleaned on a prefix restore or pruned at save (first
  save ≈1.07 GB of the 10 GB cache quota); the action also exports `CARGO_INCREMENTAL=0`
  (chela#195).
- Dev and test builds optimize four regex crates (`[profile.dev.package.*]` in `Cargo.toml`,
  chela#769): the redactor and scrub tests spend most of their time there. Workspace crates stay
  unoptimized, and debug assertions and overflow checks stay on everywhere.

## Bench quickstart

The repository ships no task files at present. `bench/run.py` takes them with `--tasks`:

```bash
python3 bench/run.py --tasks <task-file-or-dir> --max-runs 2 --harness claude-code
# caps + sandbox are code-enforced: --tasks/--max-runs/--harness required, bwrap mandatory
# for real harnesses (--no-sandbox is operator-only), verify runs network-off
```

## Testing

The `cargo test` step of CI is `scripts/ci-test.sh`, and its runner depends on where the job runs:

| Where | Command |
| --- | --- |
| CI (GitHub-hosted `ubuntu-24.04`, every `ci.yml` job on pull_request, push to main and manual runs) | pinned `cargo nextest run --workspace --locked --no-fail-fast --partition hash:K/3` in each of 3 parallel `check-test` parts, plus `cargo test --workspace --locked --doc` (nextest does not run doctests) in part 1. Over the three parts every test runs once. nextest runs each test in its own process. |
| `tools/local-gates.sh`, `tools/prepush-fast.sh` (workspace scope) | threaded `cargo test --workspace --locked`: every test is a thread of one process. |

`tools/local-gates.sh` reads its steps from `.github/workflows/ci.yml` (job `check-gates`, the gates and
self-tests), then runs the workspace tests once: the one `scripts/ci-test.sh` step of the matrix job
`check-test`, unpartitioned (threaded `cargo test --workspace --locked` off the hosted runner).
`tools/prepush-fast.sh` runs `cargo test --locked`
(`--workspace`, or `-p <crate>` for the crates the branch touches).

All of `ci.yml` runs on GitHub-hosted runners, push to main included; only `bench.yml` keeps a
self-hosted goko run on push (benchmarks need stable hardware). The `check` job is an aggregate of
`check-gates` (every gate and self-test) and `check-test` (nextest in 3 parallel parts, on every event); it is
green only if both succeeded. The threaded branch of `scripts/ci-test.sh` runs only locally, and the
`linux-repeat-shard` job runs the threaded `cargo test` (`--exact`): a pull request runs 3 passes
(matrix `shard`), each split into 2 parts by target kind (matrix `part`: unit tests, then integration tests and doctests, every
invocation `--workspace`; `scripts/ci-test-parts.sh` holds the table and proves it covers every target kind), 6 jobs on 6 fresh runners; a push to main runs 1
pass in 2 jobs. Nothing is skipped (chela#366). The `linux-repeat` job aggregates them and is green
only if every job succeeded. A shared-process run is the only
run that catches a test that leaks process state into another, so a test that passes under nextest
in `check-test` can still race there. A test that changes process environment (`set_var`/`remove_var`) must hold under
both runners: take the crate's `test_env_lock` and restore the variable with a drop guard, or run
the check in a child process with the variables set on the child `Command` only. Never a bare
`set_var`. The rule is also stated in the header of `scripts/ci-test.sh`.
