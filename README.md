<p align="center"><img src="assets/logo/chela.svg" width="96" alt="chela logo"></p>

# chela 🦞

**The lean, learning agent harness.**

chela replaces Claude Code / Codex CLI as the runtime for OpenClaw pool agents:
a Rust kernel with CI-enforced LOC budgets (`loc-budget.toml` and optional `loc-budget.d/` raises, total ceiling = the sum of the per-crate caps) that moves guardrails, task state, and
verify-before-done from prompt prose into kernel code. Full rationale and
architecture: [docs/DESIGN.md](docs/DESIGN.md) (R3, peer-approved 2026-07-24).

## Status

| Milestone | State |
|---|---|
| Phase 0 — scaffold, CI LOC gate, vendor governance | ✅ complete (9/9 ACs) |
| Benchmark harness + OS sandbox (bwrap) | ✅ complete (#3, #5 closed) |
| Smoke (B1/B2, real claude-code, sandboxed) | ✅ both passed |
| Benchmark suite (15 tasks on synthetic fixtures + spoof library) | ✅ complete (#9-#12) |
| Baseline campaign (135 runs, 3 arms, 0 stalls) | ✅ complete (stored results removed from the tree, see bench/README.md History) |
| M0 — Token Accounting Substrate | ✅ shipped (#105) |
| M1a — Policy Engine Substrate | ✅ shipped (#110) |
| M1b — Headless Policy Enforcement | ✅ shipped (#113) |
| M2 — Exit Codes (done + exit 1) | ✅ shipped (#115) |
| M3 — Context Compaction + exit 4 | ✅ shipped (#119) |
| M4 — Provider Selection (env-only) | ✅ shipped (#124) |
| M5 — Per-tool Output Truncation | ✅ shipped (#130) |
| M6 — Tool-result Cache | ✅ shipped (#135) |
| v2 Smarter Core tracks (#283, v1.14–v1.22) | ✅ ~29/31 |
| v1.23.0 — Session Orchestration Phase 1: worker protocol `--result` (#412) | ✅ shipped (PR #420) |
| Post-Phase-1 hardening: gate-rules guard (#417), hardened git (#418), random tmp suffix (#421) | ✅ shipped (PRs #425/#428/#429) |
| #412 Phase 2 — `--continue`, `--supervise` | ⏳ next |

## Install

chela ships prebuilt binaries for macOS and Linux with each release, or builds from source with Rust.

### Prebuilt binaries (macOS, Linux)

Each release on the [releases page](https://github.com/gobikom/chela/releases) carries one tarball per platform, `SHA256SUMS`, and a Sigstore bundle (`.sigstore.json`) next to every file. A tarball holds `chela`, `chela-tui`, the licenses and `NOTICE`.

| Platform | Tarball |
| --- | --- |
| macOS, Apple silicon | `chela-<version>-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `chela-<version>-x86_64-apple-darwin.tar.gz` |
| Linux, x86_64 | `chela-<version>-x86_64-unknown-linux-gnu.tar.gz` |
| Linux, arm64 | `chela-<version>-aarch64-unknown-linux-gnu.tar.gz` |

1. **Download** the tarball for your platform and `SHA256SUMS` into one directory.
2. **Check the checksum:** `shasum -a 256 -c --ignore-missing SHA256SUMS`.
3. **Optionally verify the build provenance** (needs the [GitHub CLI](https://cli.github.com)): `gh attestation verify <tarball> -R gobikom/chela --signer-workflow gobikom/chela/.github/workflows/release.yml --source-ref refs/tags/v<version> --source-digest <tag-commit-sha> --deny-self-hosted-runners`. It proves the tarball was built by this repository's `release.yml` workflow, on a GitHub-hosted runner, from that tag and that exact commit (`<tag-commit-sha>` is the 40-hex commit the tag points at, for example from `git rev-parse v<version>^{commit}`). Without `--signer-workflow`, `--source-ref` and `--source-digest` it only proves that some attested workflow of this repository built it.
4. **Install:** `tar -xzf <tarball>`, then copy both `chela` and `chela-tui` from the extracted folder to a directory on your `PATH`, for example `~/.local/bin`. (`chela-tui` is the terminal UI; with both in the same directory, typing `chela` alone in a terminal opens it. If you only want the command line, copy `chela` alone.) Check with `chela --version`; it prints `chela <version>+<commit>`.

Notes. The Linux binaries are built against glibc 2.35 (Ubuntu 22.04), so they need glibc 2.35 or newer. The macOS binaries are not signed or notarized. A file downloaded in a browser carries the quarantine flag, and Gatekeeper then refuses to run it; clear the flag on that one file with `xattr -d com.apple.quarantine chela` (a download with `curl` or `gh release download` does not get the flag). Do not turn Gatekeeper off. Apps that bundle chela, such as chela-app, sign the bundled binary with their own identity.

### Build from source

1. **Prerequisites.** Install Rust through [rustup](https://rustup.rs). The workspace declares no minimum Rust version; CI builds with the pin in `ci/rust-toolchain.version` (currently 1.98.1), so a current stable toolchain is the safe choice. A C compiler is also needed, because the bundled SQLite is built from source (Xcode command line tools on macOS, `build-essential` or `gcc` on Linux).
2. **Install.** The repository holds more than one binary package, so name the package:

   ```sh
   cargo install --git https://github.com/gobikom/chela --locked chela chela-tui
   ```

   This puts `chela` and `chela-tui` (the terminal UI) in `~/.cargo/bin`; make sure that directory is on your `PATH`, then check with `chela --version`. To install the command line alone, name only the one package: `cargo install --git https://github.com/gobikom/chela --locked chela`.
3. **Sign in.** Run `chela login` for a Claude subscription, `chela login codex` for a ChatGPT Codex subscription, or `chela login grok`. Or skip signing in and set the API key of your provider as an environment variable, see [Providers and model selection](#providers-and-model-selection). `chela login <claude|codex|grok> --json` emits NDJSON progress events with fixed failure codes for wrappers. `chela logout <claude|codex|grok> [--json]` clears chela's stored login again; a running session keeps its in-memory token until it exits. `chela doctor` checks the setup: which providers are signed in, the model and config in use, and the next step if something is missing. It only reads, never prints a key or a token, and exits 0 when ready, 1 when not.
4. **Update.** Run the same `cargo install` command again (a prebuilt install: download the newer tarball and copy the binaries over). Apps that drive chela, such as chela-app, check `chela --version` and ask for a newer one when they need it.

### The approval channel on macOS

`chela --interactive --approval-channel` lets a client such as an app answer approval requests over signed frames. On macOS a plain build or download keeps refusing it. It is offered only to a chela signed with [hardened runtime](https://developer.apple.com/documentation/security/hardened-runtime) and no entitlements:

```sh
tools/sign-macos.sh ~/.cargo/bin/chela
```

The script is in this repository; without a checkout, run `codesign -f -s - -o runtime <path to chela>`. Sign again after every install or update. A client asks `chela doctor --json` and reads `approval_channel.available`.

What this protects is the session key in chela's memory. Commands confined by `--sandbox` cannot reach it. Hooks, MCP servers and verification commands run outside that sandbox, as your user, and with developer access to other processes granted on the machine such a process can read the memory of an unhardened program (denying the debugger to attach, which chela also does, does not stop it; hardened runtime does). chela also refuses the channel unless System Integrity Protection is fully enabled: any relaxation, or a state it cannot read, refuses. Not covered: replacing or re-signing the chela binary on disk, and root.

Under `--policy allow-all` commands run on your account without the sandbox unless you ask for one, so **the approval channel is not a security boundary there**: what runs unasked can change anything you can, chela's own binary included.

`--approval-commands auto` (with `--approval-channel`, default `ask`) runs command tools without asking where only chela's default would have asked. A `tool_tiers` entry, git safety, the credential-command rule, hooks and every other refusal still apply. Sub-agents of such a session still cannot run commands, as under `ask`.

**Switching the model without the channel.** A framed client (`--interactive --input-format stream-json`) can start chela with `--allow-set-model` to have signed `set_model` frames accepted without `--approval-channel`, for example under `--policy allow-all`, or on a Mac whose chela cannot offer the channel. It opens that one frame: shell lines, file reads, sharing, plan decisions, approval answers, attachments and `command` frames (`/tasks` and so on) stay refused, and policy, sandbox and sub-agents are unchanged. Know what it does not protect. The frame's signature is the only check, and chela's memory, which holds the key, is not hardened as with the channel. Commands confined by `--sandbox` cannot forge a switch. Hooks, MCP servers, verification commands and unconfined commands (no `--sandbox`, or `--allow-tmux`) run as your user, and where the machine lets such a process read another's memory it can forge one, which changes spend and can send the conversation to another provider you have a credential for. Use a new key for every session. A client asks `chela doctor --json` and reads `allow_set_model`; an older chela has no such key and refuses the flag.

**First run.** In a terminal, `chela` with no arguments opens the terminal UI when `chela-tui` is installed next to it, and the plain prompt (the same as `chela --interactive`) otherwise. `chela --model <name>` (or `--cwd`, `--sandbox`, `--policy`, each with a value) with no task starts the same chat. Run `chela doctor` first if you are not sure you are signed in. `chela-tui` takes chela's own options directly (for example `chela-tui --model <name>`), and typing `/help` in it lists its keys and commands. Typing `/` there lists the commands and the skills of the session, and ctrl+t opens a work panel in place of the input box: the sub-agents of the session with the agent definitions on one tab, the skills on another (Enter on a skill puts `/name ` in the draft, Esc closes the panel), the tasks of the work folder on a third and the configured MCP servers on a fourth. The last two are read-only snapshots that `chela-tui` reads itself with `chela tasks list --json` and `chela mcp list --json` (at most 5 seconds and 1 MiB each), so they also work in a session where `/tasks` is off and after chela exited: choosing the tab reads it, `r` reads it again, and the row above the list says how old it is. Up, Down, Home, End, PageUp and PageDown move the mark, which stays on its task or server when a read changes the rows. In these two tabs a key asks for an action on the selected row: `a` approves, `d` denies and `c` cancels a task; `e` enables, `x` disables and `t` tests a server. The panel then shows the whole command (`run chela mcp enable docs --json?`), and only a plain `y` pressed after that row is on screen runs it; any other key, a paste, an approval request, a read that no longer lists the row or lists it changed in any column as shown (for a task also in its whole reason, which names the request it waits on, though the row shows only its first 64 characters), or 30 seconds since the action key was pressed end it with nothing run. In a terminal too narrow to show the whole command, or the whole footer sentence that says where it runs (under 59 columns), the panel says so and `y` runs nothing; the 30 seconds go on meanwhile, and a terminal made wide enough within them shows the command again, with `y` counting from 300 ms after that. `a` differs in one way: it first reads the request the task waits on, with `chela tasks show <id> --json` (the limits of the other reads, one such read at a time); until the answer is there the row says `reading the request of #4` and `y` runs nothing. The question then shows that request above the command: which point asks (dispatch, accept or irreversible), the gate that asked and the reason of its rule, and for an irreversible request the action and the command. Each character of these texts is drawn or named (`⟨U+202E⟩`), and a long text goes on in the next row, set in by four cells: nothing is cut, and no row begins with a text of the request (runs of blanks in who asked and the reason are shown as one blank). Only the first row, which begins with the panel's own `approve #4?`, and the rows of the command begin at the edge. Every other row of the request (what goes on from a row, and the row of the action and its command) is plain too, and only the command that `y` runs is bold. The command under it names the request that was read, `--expect-request` with its dispatch id and, for an irreversible request, `--expect-sha` with the whole digest of its command, so chela approves only the request that was on screen and refuses when the task waits on another one by then. `y` counts only when every row of the request, every row of the command and the footer sentence are on screen whole; the panel has 6 rows, of which the question gets 5, also in a session that shows the red `⚠` row: a question that needs that row too is asked with the red text, whole, on the panel's top border in place of the tab names (a question that fits under the red row leaves it there, and so does a terminal too narrow to hold it whole on the border). A request and its command that do not fit in those rows are not asked about (`too long to show here: read it with chela tasks show 4`). There is no question either, and one row says why, when the request could not be read, when the task is not blocked on a gate request, when chela would not approve the request (`not approvable: <reason>`), and when it is a repeat (`repeat request: approve it from a shell with --repeat`): the panel never passes `--repeat` or `--all-cwd`. For `a` the 30 seconds count from the answer of that read, since the key started a read and not a question. The command is `chela tasks approve <id> --expect-request <dispatch id> [--expect-sha <digest>]`, `chela tasks deny|cancel <id> --reason "<text>"` with a fixed text (`denied from the terminal UI`, `cancelled from the terminal UI`), or `chela mcp enable|disable|test <name> --json`, started by `chela-tui` itself with the same chela program as the reads: it runs as you, outside the session's sandbox and policy, exactly as the same line typed in a shell would (`t` starts the server's configured command). `t` alone runs in `/` and not in the work folder, so that a relative path in that command does not start a file the session wrote there (an entry that sets its own `cwd`, or names a file in the work folder by its full path, still can); a server that needs the work folder may therefore fail its test here. One action runs at a time; `chela-tui` stops a chela that has not ended after 30 seconds, and after 45 seconds for `chela mcp test`, which gives a server up to 31 seconds itself (the limit is on chela: a server that `t` started can outlive a chela that was stopped at the limit or by quitting `chela-tui`). Its first line of output, or why it failed, is written to the transcript, and the tab is read again. When you quit before it ended, a row names the command and says that its result is unknown. A failure is followed by why, in chela's own words: the first line with text of what chela printed, else of its error output (of which the first 4 KiB are kept), cleaned like every other text of chela and cut to 200 characters, also on the row above a list that could not be read (`not read · r reads again · as of 3s ago · chela exit status: 1: …`, the reason last so a narrow terminal cuts it and not the way to read again; the transcript gets the whole reason, once for each new failure). A failed approve still ends in `press a to read the request again`, because the task may wait on another request by then, or chela may have recorded the approval of a task that had already moved on (`chela tasks show <id>` says which). A row whose id is not a plain word (letters, digits, `.`, `_`, `-`; at most 64; a letter or digit first) cannot be acted on from the panel. The two tabs are unavailable (`could not start chela`) when the chela program itself lives inside the work folder. The panel needs 10 terminal rows and closes when an approval request arrives. A chat that finds a credential and is given no `--sandbox`, `--policy`, `sandbox.preset` or other sandbox grant runs its commands under `--sandbox workspace-write` by default and says so once when it starts (see [Sandbox configuration](#sandbox-configuration)). When a credential is present and no sandbox is active, the policy refuses commands (`bash`) for the whole session; a chat says so once when it starts and names the option that turns them on (`--sandbox workspace-write`), or, when the default sandbox could not start, the reason. A script or a pipe is unaffected: `chela` with no arguments, or with only those options, there still prints the usage error and exits 10.

**Answering approval requests in the terminal UI (Linux, macOS).** When the policy asks before a command, `chela-tui` shows the request but cannot answer it by default. Start it with `chela-tui --answer-approvals` to answer there: `y` allows, `a` allows for the session, `e` edits the command, `n` or `d` denies. Everything you type then goes to chela in messages signed with a key made for that session, so text printed by the model or by a tool can never count as your answer. The limits:

- It works only on Linux and macOS. On macOS both programs must be signed with hardened runtime (`tools/sign-macos.sh <path>`, once for `chela` and once for `chela-tui`, and again after every update), and System Integrity Protection must be fully on. Elsewhere, or when `chela-tui` or chela cannot keep the key safe, one line says why and the session starts as it does without the option.
- `/model`, `/status`, `/bg`, `/skills [prefix]`, `/tasks`, `/orchestrate`, `/goal`, `/compact`, `/retry`, `/stop`, `/help`, `/exit` and your skills work; a command you type during a turn runs after it. Esc and ctrl+c cancel a `/compact` too. `/retry` works only when the last prompt failed or was stopped. `/steer` is not available, and a line says so. `/tasks` and `/orchestrate` are refused by chela in a session started with `--sandbox` or `--policy`, and this option adds `--sandbox` itself (see the next point), so there they answer with that refusal; run `chela tasks` or `chela orchestrate` from a shell. A sandbox set only as `sandbox.preset` in `config.json` does not count as such a restriction, as in the plain chat: the option then adds no `--sandbox` and both commands run. With an older chela `/status`, `/bg`, `/skills`, `/tasks`, `/orchestrate`, `/goal`, `/compact`, `/retry` and `/model` without a name are not available either.
- Commands run under `--sandbox workspace-write` unless you pass `--sandbox` or `--policy` yourself or set `sandbox.preset` in `config.json`. Esc and ctrl+c stop a command that is already running, and so does quitting. Two things go on: a command whose chela was killed with SIGKILL, and, outside the sandbox, a process that the command moved to its own session (`setsid`). A stop that comes in the short moment while the sandbox is still being set up (Linux) can be missed by the command, which then starts and can run for up to 5 seconds, until the kill that follows.
- A request takes a key only after a short pause in typing (under a second), so a line you were typing when it appeared never answers it.
- `e` opens only the command, and chela gets exactly what you leave in the box. It is offered for shell commands that the box can show as they are; for any other action, allow it or deny it.
- A plan that waits for your answer is shown the same way: `y` accepts all its steps, `n` or `d` rejects it. You cannot edit a plan here.
- Esc does not close a request, because chela is waiting for the answer: press `y` or `a` to allow, `n` or `d` to deny, or ctrl+c to stop the turn.
- The option belongs to the terminal UI. With `--plain` or without a terminal it is ignored and a line says so.
- Known limit: for a moment at the start of a session, before chela protects its own process, a program that already runs under your account may be able to read the session's key. The session's own commands start later and cannot.

Need a reminder of a command or flag later? `chela help` prints a short page and `chela help <topic>` one section (`commands`, `options`, `auth`, `tools`, `exit-codes`, `login-json`, `all`).

## Layout

- `crates/` — kernel workspace stubs (budgets: `loc-budget.toml` plus optional per-PR raises in `loc-budget.d/`, gate: `scripts/loc-gate.sh`)
- `bench/` — benchmark runner (`run.py`), tasks, fixtures; standards in
  [docs/EVAL-STANDARDS.md](docs/EVAL-STANDARDS.md)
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

## Bench quickstart

```bash
python3 bench/run.py --tasks bench/tasks/batch1 --max-runs 2 --harness claude-code
# caps + sandbox are code-enforced: --max-runs/--harness required, bwrap mandatory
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

## Git commit author

chela runs every bash child with `HOME` pinned to `<workspace>/.sandbox-home`, which hides
your `~/.gitconfig`, so git would otherwise author commits as `<OS name> <user@hostname>`.
Set the author in `config.json`:

```json
{"git": {"author": "chela <371166334+chela-harness@users.noreply.github.com>"}}
```

The value must be `Name <email>`: a non-empty name without `<`, `>` or control characters, and
one `local@domain` email. Anything else fails at load. When set, every bash child (sandboxed
or not, supervised or not) and `monitor_start` gets `GIT_AUTHOR_NAME` and `GIT_AUTHOR_EMAIL`.
Only the author is set. The committer stays the operator: it comes from the repo-local
`user.name`/`user.email` or from `GIT_COMMITTER_*`. chela also adds `user.useConfigOnly=true`
to the child's `GIT_CONFIG_*` block, so a missing committer identity makes `git commit`
fail rather than fall back to `user@hostname`. The same setting also makes `merge`, `rebase`,
`cherry-pick`, `stash` and `tag -a` fail when no committer identity is configured. The config
overrides a `GIT_AUTHOR_*` inherited from chela's own environment, but a `GIT_AUTHOR_*` value
in an operator-configured `extra_env` (the operator's secrets injection, not model-controlled)
overrides the config. An `extra_env` that sets `GIT_CONFIG_COUNT` or `GIT_CONFIG_KEY_n` can
also drop the no-fallback guard on unsupervised paths. With no `git.author`, the child environment is unchanged. This is
attribution, not a security boundary: a command can still set `GIT_AUTHOR_*` itself.
The author is applied by the `ChelaToolExecutor` tool path (`with_git_author`). The library entry
points `chela_tools::bash::execute_bash` and `chela_tools::monitor::Monitor::start` do not apply `git.author`: they pass no
author, so their children keep the unchanged environment. An inherited `GIT_CONFIG_COUNT` above
1024, or one that does not parse as a number, is not trusted: the block is rebuilt from index 0 with
only `user.useConfigOnly`, so inherited `GIT_CONFIG_KEY_n`/`GIT_CONFIG_VALUE_n` entries are dropped
for that child.
The repo-configured verify commands (`verify_commands`, `test_after_edit`) run with the same author and `user.useConfigOnly` guard.
Commits are attributed to chela so the history shows which changes the harness made.

## Sandbox configuration

Set `sandbox.preset` in `config.json`, for example `{"sandbox":{"preset":"workspace-write"}}`.
The `--sandbox` flag overrides this setting. The available presets are `read-only`,
`workspace-write`, and `danger-full-access`. Without the setting a run has no preset, with one
exception: a terminal chat (the plain prompt on a terminal, or `chela-tui`) that finds a credential
and is given no `--sandbox`, no `--policy`, no gh token file (`sandbox.gh_token_file` or
`--gh-token-file`) and no tmux socket (`sandbox.tmux` or `--allow-tmux`: a granted socket runs
commands on the host, outside any sandbox) runs under `workspace-write` (chela#465). It says so
in one start-up line (`this chat runs sandboxed (workspace-write): …`), and `process_start`
carries `"sandbox":"workspace-write","sandbox_default":true`. Commands may then write only inside
the work folder (operator verify commands excepted, see below), and on macOS they have no network and cannot read the home directory outside
the work folder. To opt out, start with `--sandbox danger-full-access` or `--policy allow-all`:
`--sandbox danger-full-access` turns the default off, but commands then stay refused as without
it; only `--policy allow-all` gives unconfined commands. Under it chela still refuses the pushes to
`main`/`master` it recognises, but that check reads command text and can be missed: protect
important branches on the server (branch protection) before you use it. A policy override of
`headless.bash-capability` (the committed file or `CHELA_POLICY_OVERRIDE`) does not turn the
default off: under it commands stay confined.
Where that sandbox cannot start (Windows, no user namespaces or no trusted `sandbox-exec`, a
credential inside the work folder, a secrets config that failed to load), the default is
dropped: the run is the same as without it, and the startup notice says why
(`Could not start the sandbox: <reason>`). Like a config preset, the default leaves `/orchestrate`
on, and sub-agents of the chat get the same preset. `-p`, stream-json without the `chela-tui`
marker (also on a terminal), framed sessions, `--proactive --unattended`, orchestrate and the
supervisor never get it.
Operator verify commands (`verify_commands` and `test_after_edit`) run outside the sandbox,
even with a confining preset. They receive no provider API keys; `GH_TOKEN`/`GITHUB_TOKEN` are
passed so a verify command can run `gh`.

When confined Bash runs in a linked git worktree and the worktree's registration validates
(the gitfile, its back-pointer and `commondir` agree, and the common dir is a real git dir
that is not HOME or an ancestor of HOME), the repository's common git dir is readable, read-only, so `git` can read
history. `objects/info/alternates` targets are not granted. A common dir that holds the
workspace, or sits at or above HOME, is never granted.

**This read grant is automatic.** There is no opt-in and no setting to turn it off (chela#363):
whenever the workspace is a linked worktree of a repository, confined Bash can read that
repository's whole common git dir (all refs, objects and `config`, including other branches
and other worktrees' registrations), read-only. Nothing in it becomes writable. Besides the
checks above, chela requires the worktree's `.git` gitfile to be no newer than the
registration's `HEAD` (`registration_not_older`: the gitfile's ctime must not be later than
the mtime of `<common>/worktrees/<name>/HEAD`). This stops an untrusted repo that is cloned
or unpacked at the path of a stale registration (a worktree dir deleted without
`git worktree prune`) from getting the grant. Known limits of that check: **(I1)** a
directory that existed before the registration and is then moved (`mv`) onto the stale path
keeps its old ctime and passes (this needs an attacker-prepared tree at a predicted path);
**(M1)** a gitfile already planted at the stale path passes once a git command in the main
repo rewrites that registration's `HEAD`, for example `git branch -m` on the branch the
stale worktree had checked out (renaming any other branch does not touch it). M1 needs both
a planted tree and that action by you in the main repo. A gitfile written after the refresh
still fails, because its ctime is later than the new `HEAD` mtime. Either limit gives
read-only access to the repository's git data. To avoid the grant, run chela in a separate
clone (where `.git` is a directory, not a gitfile) instead of a linked worktree. To avoid
the stale-registration risk: remove worktrees with `git worktree remove`; `git worktree
prune` drops only registrations that are both unlocked and missing, so a **locked**
worktree survives it (and `git worktree list` marks it `locked`, not `prunable`). Run
`git worktree unlock <path>` first and then prune or remove it (plain `git worktree remove`
also refuses a locked worktree; `git worktree remove -f -f <path>` overrides the lock); and check
`git worktree list` before putting a repo you do not trust at a path that was once a
worktree.

ภาษาไทย — สิทธิ์อ่าน git ของ linked worktree นี้ให้อัตโนมัติ ไม่มีสวิตช์เปิด/ปิด (chela#363):
ถ้า workspace เป็น linked worktree ของ repository ใด confined Bash จะอ่าน common git dir
ทั้งหมดของ repository นั้นได้แบบอ่านอย่างเดียว (refs, objects และ `config` ทั้งหมด รวมถึง
branch อื่นและ worktree อื่น) แต่เขียนอะไรในนั้นไม่ได้ นอกจากการตรวจด้านบนแล้ว chela ยังตรวจ
ลำดับเวลา (`registration_not_older`): ctime ของไฟล์ `.git` (gitfile) ต้องไม่ใหม่กว่า mtime ของ
`<common>/worktrees/<name>/HEAD` เพื่อกัน repo ที่ไม่น่าไว้ใจซึ่งถูก clone หรือแตกไฟล์ลงที่ path
ของ registration ค้าง (ลบโฟลเดอร์ worktree โดยไม่รัน `git worktree prune`) ข้อจำกัดที่รู้อยู่:
**(I1)** โฟลเดอร์ที่มีอยู่ก่อน registration แล้วถูก `mv` มาวางที่ path นั้น ctime เดิมติดมาด้วย
จึงผ่านการตรวจ (ต้องมีโฟลเดอร์ที่ผู้โจมตีเตรียมไว้ที่ path ที่เดาได้); **(M1)** gitfile ที่ถูกวางไว้ที่ path
ค้างอยู่ก่อนแล้วจะผ่าน เมื่อคำสั่ง git ใน repo หลักเขียน `HEAD` ของ registration นั้นใหม่ เช่น
`git branch -m` กับ branch ที่ worktree ค้างนั้น checkout อยู่ (เปลี่ยนชื่อ branch อื่นไม่กระทบ) M1
ต้องมีทั้งโฟลเดอร์ที่ถูกวางไว้และการกระทำของผู้ใช้ใน repo หลัก ส่วน gitfile ที่เขียนหลังจากนั้นยังไม่ผ่าน
เพราะ ctime ใหม่กว่า mtime ของ `HEAD` ใหม่ ผลของทั้งสองกรณีคืออ่าน git data ได้อย่างเดียว
วิธีเลี่ยงสิทธิ์นี้: ใช้ clone แยก (ที่ `.git` เป็นโฟลเดอร์ ไม่ใช่ gitfile) แทน linked worktree
วิธีเลี่ยงความเสี่ยงจาก registration ค้าง: ลบ worktree ด้วย `git worktree remove`; `git worktree prune`
ลบเฉพาะ registration ที่ไม่ได้ lock และโฟลเดอร์หายไปแล้ว worktree ที่ **lock** อยู่จะรอด prune (และ
`git worktree list` แสดงเป็น `locked` ไม่ใช่ `prunable`) ให้รัน `git worktree unlock <path>` ก่อน แล้วจึง
prune หรือ remove (`git worktree remove` แบบปกติก็ปฏิเสธ worktree ที่ lock อยู่เช่นกัน
`git worktree remove -f -f <path>` ข้าม lock ได้); และดู `git worktree list` ก่อนวาง repo ที่ไม่น่าไว้ใจลงใน path ที่เคยเป็น worktree

`--trusted-path` roots (and the default `~/.task-state`) are readable and editable by every
file tool (`read_file`, `read_files`, `edit_file`, `grep_search`, `glob_search`,
`write_file`). Confined Bash does not get them. The operator preset alone decides whether
Bash is confined; `dangerouslyDisableSandbox: false` without a confining preset is noted
and ignored.

Confined Bash does not mount the host `gh` config directory or inherit GitHub tokens.
Without a token file, `gh` starts logged out. To grant a token, use `--gh-token-file
<path>` or `sandbox.gh_token_file`. The file must be absolute, outside the workspace,
regular, not a symlink, and not world-readable. Invalid files fail closed without
falling back to stored credentials. `--no-gh` or `sandbox.gh: false` conflicts with
setting a token file. The agent can read a token it was granted. Chela refuses to
launch if the workspace or another baseline mount would expose any existing `gh` store:
`GH_CONFIG_DIR`, an absolute `$XDG_CONFIG_HOME/gh`, or `$HOME/.config/gh`.

### tmux access in confined Bash (opt-in, high risk)

`--allow-tmux <socket>` (or `sandbox.tmux` in `config.json`; the flag wins) binds one
named tmux socket file into filesystem-confined Bash and `monitor_start`. It is off by
default and Linux-only.

> **WARNING — a granted tmux socket is a full escape hatch.** A tmux client that can reach
> the socket can run arbitrary commands on the HOST, outside chela's sandbox, through
> `run-shell`, `new-window`, or `send-keys` into a shell pane. It can also talk to other
> tmux servers over the same socket path or the tmux peer protocol, including the agent's
> own server. The chela#1307 invariant ("the model cannot type into its own pane") does
> **not** hold while this grant is active. Grant only a dedicated worker server you are
> willing to expose.

What the grant does limit: chela binds exactly the one named socket file (not the rest of
`/tmp/tmux-$UID`), makes the containing directory read-only inside the sandbox, and strips
`TMUX`/`TMUX_PANE` from the confined command. Those reduce accidental exposure; they do
not make a granted socket safe.

Validation (at startup when a confining preset is active, and again at launch): the path
must be absolute, exist, be a unix socket, and not be a symlink; it must not be inside the
workspace, nor live in a directory that is the workspace or one of its parents; and, only
when `$TMUX` is set, it must not be the agent's own server (same canonical path or
device+inode). When Bash runs unconfined (no confining preset) the grant is inert: there
is no sandbox to bind into, and the model already has host access.

```sh
tmux -L worker new-session -d -s build   # a dedicated server you are willing to expose
chela --sandbox workspace-write --allow-tmux /tmp/tmux-$(id -u)/worker ...
# inside confined bash:  tmux -S /tmp/tmux-$(id -u)/worker ls
```

## Providers and model selection

chela routes by model-name prefix (`crates/chela-providers/src/provider.rs`,
`ProviderKind::detect`); no config file needed:

| Prefix | Provider | API key env | Base URL env (default) |
|---|---|---|---|
| `claude-`, (no match) | Anthropic | `ANTHROPIC_API_KEY` | `ANTHROPIC_BASE_URL` (`https://api.anthropic.com`) |
| `gpt-`, `o1-`, `o3-`, `o4-` | OpenAI | `OPENAI_API_KEY` | `OPENAI_BASE_URL` (`https://api.openai.com/v1`) |
| `glm-` | GLM (z.ai, OpenAI-compatible) | `GLM_API_KEY` | `GLM_BASE_URL` (`https://open.bigmodel.cn/api/paas/v4`) |
| `chatgpt-codex/` | ChatGPT Codex backend | file-based auth store | `CHATGPT_CODEX_BASE_URL` |
| `deepseek-` | DeepSeek (OpenAI-compatible Chat Completions) | `DEEPSEEK_API_KEY` | `DEEPSEEK_BASE_URL` (`https://api.deepseek.com`) |
| `opencode/` | OpenCode gateway (OpenAI-compatible; the prefix is stripped on the wire) | `OPENCODE_API_KEY` | `OPENCODE_BASE_URL` (`https://opencode.ai/inference/openai/v1`) |

DeepSeek models (and `opencode/deepseek-*`) run with `thinking: {"type": "enabled"}`: each
assistant turn's `reasoning_content` is kept with the message and sent back on every later
request, as DeepSeek requires on tool loops. Reasoning is never printed, and never sent to other
providers. Only the current tool loop (after the last user prompt; notices, steers, plan notes
and PostCompact output that chela injects mid-turn do not end it) carries its stored reasoning;
earlier assistant turns are sent with an empty `reasoning_content`, which DeepSeek accepts.
The local token estimate counts reasoning only for these models. A session saved with
reasoning cannot be loaded by a chela from before this feature (`unsupported block type:
reasoning`): it starts a fresh session and leaves the old one on disk, or refuses `--resume`
if the session holds a goal. The reasoning effort is left at the API default. Both are metered
by the paid-send guard, including OpenCode `-free` models, except OpenCode Go (below).

OpenCode defaults to the Zen endpoint. For an OpenCode Go subscription, point it at the Go
endpoint: `OPENCODE_BASE_URL=https://opencode.ai/inference/go/v1 chela -p "say hello" --model opencode/deepseek-v4.1-flash`.
Go is a flat subscription, so it is not metered by the paid-send guard (no per-token budget
check); Zen stays metered.
chela identifies itself to OpenCode with `User-Agent: chela/<version>` and a stable
`x-opencode-session` id per conversation, as the Go docs require (other providers get neither).

```bash
chela -p "say hello" --model glm-5.3                 # GLM 5.3 — current GLM example
chela -p "say hello" --model agent/claude-opus-4-6   # Claude subscription
chela -p "say hello" --model chatgpt-codex/gpt-5.5   # ChatGPT Codex backend
chela -p "say hello" --model deepseek-flash            # DeepSeek V4.1 Flash (DeepSeek API)
chela -p "say hello" --model opencode/deepseek-v4.1-flash  # V4.1 Flash via OpenCode
chela -p "task" --model chatgpt-codex/gpt-6-astra    # GPT-6 Astra (also: gpt-5.6-sol, gpt-5.6-terra)
chela --prompt-file task.txt --model glm-5.3         # task read from a file, kept out of argv
```

`agent/` models run your installed `claude` with `--setting-sources user`: a project's
`.claude/settings.json` and `settings.local.json` are not loaded. A `claude` too old to know
that flag fails with a message to update it.

`--prompt-file <path>` replaces `-p` (the two are mutually exclusive). Use it when the prompt
must not appear in `ps` or `/proc/<pid>/cmdline`, which any local user can read. `chela
orchestrate` passes its LLM-decision prompt this way (chela#469), in a 0600 file inside the
0700 decision dir.

chela never switches models automatically (chela#627) — only the interactive
`/model` command changes the model, so a `-p` run always stays on `--model`.
`--fallback` (repeatable, comma-separated; no `agent/` models) pre-builds extra
`/model` candidates; `/model <name>` also builds any non-`agent/` model on demand,
with or without `--fallback`. Errors are retried on the same model: a rate-limited
response (429, or z.ai's internal error 1302) is retried by its own bounded
rate-limit layer — see "Rate-limit retries and concurrency" below — a provider
outage by the turn-level retry, and an auth failure (401/403) after 30s, 60s and
120s with a credential reload before each retry. When retries run out the REPL
keeps your context and suggests `/model <name>` then `/retry`; `-p` exits 3 on
auth (1 otherwise). `CHELA_AUTH_BACKOFF_SECS` (1–5 comma-separated seconds, each
≤ 600, e.g. `0,0,0` in tests) overrides the 30/60/120 schedule and is announced
on stderr; an invalid value is warned and ignored.

```bash
chela --interactive --model glm-5.3 --fallback claude-sonnet-5   # then: /model claude-sonnet-5
chela --interactive --model claude-sonnet-5 --fallback glm-5.3,gpt-5.5
```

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
Resuming a session that recorded a handoff commit (`--continue <id> --result`, or `--continue` /
`--resume`, which resume the directory's latest session) also checks the git HEAD of the
working directory: if HEAD cannot be read there (not a repository, git fails) or names another
commit, chela exits (policy block) naming the commit and the directory. Run it from inside the
repository at that commit, or start a fresh run without `--continue`.

`/bg` (chela#1011) lists the background agents and monitors still running — kind, id,
label and age — or `Background: nothing running`. On a terminal the pinned status block
also ends with one dim tray row (`⧗ 2 agents (…) · 1 monitor (…) · /bg`) while any are
running; monitor descriptions go through the monitor's secret redactor.

Auto-compaction triggers on the provider's real occupancy (above 80% of the window). It then
sizes the summary with a local `chars/4` estimate, and that estimate under-reads dense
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

`/steer <text>` typed while a turn runs is injected into that turn as ONE user
message at its next step boundary (chela#839) — the model sees a mid-turn
redirect, not a new task. While idle it runs as an ordinary prompt; a steer
that arrives after the turn's last step runs as the next prompt, ahead of
already-queued lines. `STOP`/Ctrl-C still win within one step, and a steer
dropped that way is warned on stderr. `/steering` and `/steerx` are ordinary
lines. `/steer` is a routing prefix, not an escape: a payload that is itself a
REPL command (e.g. `/steer /exit`) runs as that command whenever the steer is
routed as a prompt — while idle, or after the turn's last step.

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

Cost/context accounting per model family lives in
`crates/chela-context/src/usage.rs` — `glm-5.3` is priced at the 5.x tier
($1.40/$4.40 per M, cache $1.40/$0.26; seeded at glm-5.2 rates pending official
z.ai pricing) and all `glm-*` models report the 1M context window.

### TLS trust (corporate proxies, `CHELA_CA_BUNDLE`)

chela verifies provider and tool servers with the operating system's trust store: the Keychain and MDM profiles on macOS, the distro CA store on Linux (where `SSL_CERT_FILE` and `SSL_CERT_DIR`, when set, replace the system store). If the system store cannot be read, chela falls back to its bundled Mozilla roots and prints one warning; if `SSL_CERT_FILE` or `SSL_CERT_DIR` is present (even empty) and the system store is unusable, it trusts no system certificate at all (no fallback) and says so.

`CHELA_CA_BUNDLE=/abs/path/ca.pem` adds the PEM certificates in that file to the trust. It is additive, read once at startup, and an empty value counts as unset. A bad file (missing, not PEM, no certificate, over 4 MiB, or a certificate the verifier rejects) prints `CHELA_CA_BUNDLE not used: <reason>` (never the path) and the whole file is ignored; it never widens trust. A child chela inherits the variable.

A certificate failure reads `http error: error sending request for url (...): untrusted TLS certificate (<class>) - a network proxy may be intercepting TLS; trust its root CA in the system store or set CHELA_CA_BUNDLE to a PEM file`. Other send failures now carry their cause after the same prefix.

chela เชื่อถือ CA ตาม trust store ของระบบปฏิบัติการ (Keychain/MDM บน macOS, CA store ของ distro บน Linux) ถ้าอ่าน store ไม่ได้จะใช้ root ที่แถมมาและเตือนหนึ่งบรรทัด
ตั้ง `CHELA_CA_BUNDLE=/path/ca.pem` เพื่อ **เพิ่ม** root จากไฟล์ PEM (อ่านครั้งเดียวตอนเริ่ม; ค่าว่าง = ไม่ตั้ง) ไฟล์ที่ใช้ไม่ได้จะถูกข้ามพร้อมข้อความ `CHELA_CA_BUNDLE not used: <เหตุผล>` โดยไม่ขยายความเชื่อถือ
เมื่อใบรับรองไม่น่าเชื่อถือ ข้อความจะขึ้นต้น `http error: error sending request` แล้วตามด้วย `untrusted TLS certificate (...)`

### Network proxy (environment variables only)

chela reaches a proxy only through environment variables, read by the HTTP client (reqwest) when a client is built: `HTTPS_PROXY` for `https://` URLs, `HTTP_PROXY` for `http://` URLs, `ALL_PROXY` for both when the specific one is unset, and `NO_PROXY` for hosts that skip the proxy (comma-separated names, domain suffixes and CIDR ranges, or `*`). The lowercase forms work too, and the uppercase one wins when both are set. While `REQUEST_METHOD` is set (a CGI environment) the HTTP client ignores all of these variables and connects directly. A proxy URL must be `http://` or `https://`; `socks5://` is not supported (the build has no SOCKS support). This holds for provider, `http_fetch` and MCP HTTP requests alike, and a child chela inherits the variables.

There is **no system proxy and no PAC**: chela does not read the macOS Network settings, the Windows internet options, `networksetup`, or a PAC/WPAD script. On a network that needs one, export the variables in the shell that starts chela, for example `HTTPS_PROXY=http://proxy.example:3128 NO_PROXY=localhost,127.0.0.1,.corp.example chela ...`. A proxy that intercepts TLS also needs its root CA trusted (see above). Two requests ignore the variables on purpose and connect directly: the Grok usage lookup and `x_search`.

chela อ่านค่า proxy จาก environment variable เท่านั้น: `HTTPS_PROXY` / `HTTP_PROXY` (และ `ALL_PROXY`) กับ `NO_PROXY` สำหรับโฮสต์ที่ไม่ผ่าน proxy (ตัวพิมพ์เล็กก็ใช้ได้) ไม่อ่าน system proxy ของ macOS/Windows และไม่รองรับ PAC; ถ้าเครือข่ายต้องใช้ proxy ให้ตั้งตัวแปรเองก่อนรัน chela

## Rate-limit retries and concurrency (chela#882, chela#907)

A rate-limited response (HTTP 429, or z.ai's internal error 1302) is retried on
the SAME provider and model, by exactly one layer — `FallbackApiClient` in
`crates/chela-providers/src/fallback.rs` — never by the turn-level
provider-outage retry and never by a model switch. Five `~/.chela/config.json`
keys control it; a value outside its range, or of the wrong JSON type, is
rejected at config load, never silently clamped:

| Key | Default | Range |
|---|---|---|
| `rate_limit_max_retries` | 6 | 0–20 |
| `rate_limit_backoff_min_secs` | 15 | 1–600 |
| `rate_limit_backoff_max_secs` | 60 | 1–600, and ≥ `rate_limit_backoff_min_secs` |
| `retry_after_max_secs` | 120 | 1–600 |
| `provider_concurrency` | 3 | 1–64 |
| `provider_call_budget_secs` | 100 | 1–100 |

When the response carries a `Retry-After` header, the wait is that value,
capped at `retry_after_max_secs` and floored at 1 second (chela#907 — a
`Retry-After: 0`, or a past HTTP-date, would otherwise retry in a tight loop).
Without a `Retry-After` header, the wait follows an exponential backoff
between `rate_limit_backoff_min_secs` and `rate_limit_backoff_max_secs`. Either
way the wait is bounded on both sides: at least 1s, at most the configured
ceiling.

`provider_call_budget_secs` (agent-devops#1476) is the wait budget of one provider call:
the backoff, `Retry-After` and auth sleeps plus the time of attempts that failed. A wait
that does not fit in what is left ends the call at once with `provider_budget_exhausted`
(attempts, seconds spent and budget named), which the turn loop does not retry. It does
not cover a connection that hangs before the first response byte, nor a healthy stream.

`provider_concurrency` caps how many requests for the same provider credential
are in flight at once, inside one chela process. A subagent (the `agent` tool)
runs as its own OS process, so this cap applies per chela process, not across
the whole host — a host-wide cap is tracked separately (chela#911).

## Worker result (`--result`)

When given `--result <path>`, a one-shot run writes a `WorkerResult` JSON file
(schema 1) atomically at exit — on success, error, and startup-failure paths, and when
`--continue <id> --result` refuses to continue (`exit_reason` is the stream `error` code:
`session-select-failed`, `head-check-failed` or `goal-load-failed`).
A parent process reads `$?` first, then the file:

```bash
chela -p "implement step 3" --result r.json > log.ndjson
echo "exit=$?"
jq .status r.json   # completed | failed | stopped | context_exhausted | error
```

The file is the contract: `$?` is authoritative, and a missing file with
`$? != 0` is itself the signal. The same JSON is persisted on the SQLite
task row when a session store is open (`persisted` field reports whether
that succeeded).

### Exit-code contract

| Code | Status | Exit reason |
|------|--------|-------------|
| 0 | completed / stopped | done / assistant_stopped |
| 1 | failed / error | done_failure / turn_failed |
| 2 | error | policy_capability_denied |
| 3 | error | provider_auth / startup |
| 4 | context_exhausted | context_exhausted |
| 10 | — | internal error (write failure / validation; framed `--session-dir` session or plain `--interactive`: fail-closed — see `process_end.reason`) |
| 11 | completed | done (the run finished, but its delegation reply was not delivered: `reply-undelivered`; plain `-p` only, see the mailbox section) |
| 101 | — | panic (no result file; documented gap) |

A startup failure (for example a missing `--cwd`, exit 10) in text mode prints
`❌ startup failed (exit code N): [code] message` on stderr. In stream-json the same cause is
an `error` event (followed by `turn_end`) on stdout, and no `❌` line is printed (chela#626).

A trusted-root problem at startup uses the code `trusted_path` and exits 10, for example a
`--trusted-path` that does not resolve or a default root that cannot be created, or, for a
subagent, one that is no longer in canonical form, a default root that differs from the parent's,
or a missing or mismatched `CHELA_SUBAGENT_ROOT_IDS`. `CHELA_SUBAGENT`,
`CHELA_SUBAGENT_TASK_STATE_ROOT`, `CHELA_SUBAGENT_ROOT_IDS`, `CHELA_SUBAGENT_PING_REPLY_ROOT` and
`CHELA_PARENT_SESSION_ID` are render-owned: the kernel sets them when it launches a subagent, and a
caller does not. Setting `CHELA_SUBAGENT` by hand makes chela start as a subagent, which needs the
other rendered keys; without them it refuses to start, before any tool or model call, with
`[trusted_path] subagent started without CHELA_SUBAGENT_TASK_STATE_ROOT: launch it through the
agent tool` and exit 10. With no credential at all, such a start fails earlier with exit 3
(`provider_auth`). Unset it to run chela normally.

A subagent is never launched with `--mcp` or `--recall`, and a caller cannot add them: each
starts servers (operator-configured commands), and `--mcp NAME` would start even an
`autoload: false` server the parent never started. The child's MCP tools are bounded by the
`--tools` list it is given, which holds only the parent's. The child itself starts only the
servers marked `allow_in_children: true` (see MCP servers below). An `agent` tool `model` (per call or
from a definition's `model:`) must run on the parent's provider and credential set: the `agent/`
bridge, `anthropic`, `codex`, `openai`, `zai`, `grok`, `deepseek` and `opencode` are separate.
A model registry alias is resolved first, through the registry the child would read
(`CHELA_MODEL_REGISTRY`, else `soul-orchestra/models.lastgood.yaml` under the config directory),
and the child is given the resolved id. A model other than the parent's must name its provider
(`claude-…`, `gpt-…`, `glm-…`, `chatgpt-codex/…` and so on); an unprefixed name is refused.
A refused model starts no child, and the error names the model and the providers but no
credential (chela#157).

ภาษาไทย — ซับเอเจนต์ไม่ได้รับ `--mcp` หรือ `--recall` และผู้เรียกใส่เพิ่มเองไม่ได้ เพราะทั้งสองสั่งให้เริ่ม
server (คำสั่งที่ operator ตั้งไว้) และ `--mcp NAME` จะเริ่มได้แม้ server ที่ตั้ง `autoload: false` ซึ่งพาเรนต์ไม่ได้เริ่ม
เครื่องมือ MCP ของซับเอเจนต์ถูกจำกัดด้วยรายการ `--tools` ที่ได้รับ ซึ่งมีเฉพาะของพาเรนต์ และซับเอเจนต์เริ่มเองเฉพาะ server
ที่ตั้ง `allow_in_children: true` (ดูหัวข้อ MCP servers) ส่วน `model` ของเครื่องมือ
`agent` (ต่อการเรียก หรือจาก `model:` ใน definition) ต้องใช้ provider และชุด credential เดียวกับพาเรนต์ โดย bridge
`agent/`, `anthropic`, `codex`, `openai`, `zai`, `grok`, `deepseek` และ `opencode` นับเป็นคนละชุด alias ใน model registry
จะถูกแปลงก่อนด้วย registry เดียวกับที่ซับเอเจนต์จะอ่าน (`CHELA_MODEL_REGISTRY` หรือ `soul-orchestra/models.lastgood.yaml`
ใต้ config directory) แล้วส่ง id ที่แปลงแล้วให้ซับเอเจนต์ model ที่ไม่ใช่ของพาเรนต์ต้องระบุ provider ในชื่อ (`claude-…`,
`gpt-…`, `glm-…`, `chatgpt-codex/…` เป็นต้น) ชื่อที่ไม่มี prefix จะถูกปฏิเสธ
model ที่ถูกปฏิเสธจะไม่เริ่มซับเอเจนต์ ข้อความ error ระบุชื่อ model และ provider แต่ไม่ระบุ credential ใดๆ (chela#157)

## Read-only review pass (chela#747)

A one-shot run that can read the workspace (plus the trusted roots below) through its tools, with no write tools, no shell and no MCP. The model's prompt also carries project context chela loads itself (see the last bullet):

```sh
env -u CHELA_TRUSTED_PATHS chela -p "<review prompt>" --cwd <bundle> \
  --tools read_file,grep_search,glob_search --mcp none \
  --sandbox read-only --policy headless --result result.json
```

- `--tools` narrows the tool set (never widens; `agent` is always dropped); `bash`,
  `write_file`, `edit_file` and every MCP tool are refused as "not enabled". The `skill` tool
  may still be advertised to the model, but the executor refuses it the same way.
- `--mcp none` starts no MCP server, whatever `~/.chela/config.json` lists. Do not add
  `--recall`: it admits that one memory server even under `--mcp none`.
- File tools are confined to `--cwd` plus the trusted roots (default `~/.task-state`); chela's
  credential and config files under `$CHELA_HOME` are outside it unless `--cwd` contains
  `$CHELA_HOME`. `CHELA_TRUSTED_PATHS` in the environment adds more trusted roots, hence the
  `env -u` above. Never point `--cwd` at `$HOME` or at any directory that contains a credential or
  secrets store (`~/.config/chela`, `~/.codex`, `~/.claude`).
- `--sandbox read-only` also refuses `write_file`/`edit_file` if a tool list ever widens.
- The model's prompt also carries inputs chela loads itself, outside the file tools: instruction
  files from `--cwd` and every parent directory (`CLAUDE.md`, `AGENTS.md`, `CLAUDE.local.md`,
  `.claude/CLAUDE.md`, `.claude/AGENTS.md`, `.claude/instructions.md`), global instructions from
  `$CLAUDE_CONFIG_HOME/CLAUDE.md` (or `~/.claude/CLAUDE.md`), `$CODEX_HOME/AGENTS.md` (or
  `~/.codex/AGENTS.md`), and `$CHELA_HOME/instructions.md`, prompt overrides in
  `<cwd>/.chela/prompt/` and `$CHELA_HOME/prompt/`, the names of skills found under
  `.claude/commands` and `.claude/skills`, and the branch line and changed-file count of the
  enclosing repository's `git status`. Disable individual global files with
  `instructions.load_claude`, `instructions.load_codex`, or `instructions.load_chela` in
  `config.json`; `--no-user-instructions` skips the globals and parent instructions.
  Treat the bundle as untrusted input: stage it in a directory
  outside any git repository, with no `.chela/`, `.claude/`, `CLAUDE*.md` or `AGENTS.md` of the
  PR under review, and none of your own above it.
- The default trusted root is `.task-state` in the PARENT of `$CHELA_HOME` (`~/.task-state` for
  the default `~/.chela`) and is always readable by the review pass. To keep other sessions' state
  out of reach, set `CHELA_HOME=<fresh-dir>/.chela` where `<fresh-dir>` is created for this review
  alone and is not shared (not `/tmp` itself), so the root becomes `<fresh-dir>/.task-state`. This
  layout is described from the source and is not covered by the test.
- There is no `--output-schema`; validate the final message yourself (the review CLI fails closed).
- A clean run exits 0 with `status` `completed` or `stopped`; the answer is `summary` in the
  `--result` file.

`crates/chela/tests/review_pass_e2e.rs` covers the tool set, `--mcp none`, the refusals and the credential probes on the shipped binary. The prompt inputs and the `--sandbox read-only` layer above are described from the source, not covered by that test.

## Event log (JSONL)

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
description, source}]` with `source` one of `project`, `user`, `built-in`), and three facts
about how commands are treated:

- `bash` (chela#510): `off`, `confined` or `unconfined`: whether commands (`bash`) can run in
  this session and whether they run confined, as the policy this run resolved decides it, so a
  client does not rebuild the rule from the three keys below. `off` means the policy refuses
  commands (credentials are available and no sandbox is active) and no override lifts that.
  Under `--approval-channel` no override lifts the refusal, so it reads `off` there, as the startup notice says. Other layers (a hook, a tier, an approval prompt) can still refuse or ask for a call. Left
  out when not known.
- `policy`: the policy the run resolved, `headless` or `allow-all`. It is not always the
  `--policy` you typed: with none typed, a run that finds no credential resolves to `allow-all`.
- `confinement_active`: whether the policy engine treats the run as confined to the work
  folder. `false` is not a statement that a write outside the work folder will succeed.
- `sandbox` (chela#465): the preset commands run under (`read-only`, `workspace-write` or
  `danger-full-access`), left out when there is none; `sandbox_default: true` (left out
  otherwise) says chela chose `workspace-write` for a terminal chat with a credential.
- `bash_override: true` (left out otherwise): a policy override names the rule that turns
  commands off. That rule exists only when credentials are available (on disk or in the
  environment) and no sandbox is active, so the override changes nothing in a session without
  credentials. It matters when `policy` is `headless` and `confinement_active` is `false`:
  commands can then run unconfined, but other rules can still refuse a call, such as
  calls that need approval, calls made while the session is unattended, and calls after the
  expiry date of an override file entry (`CHELA_POLICY_OVERRIDE` has no expiry). With `confinement_active:
  true` commands are confined regardless; with `policy: allow-all` there is no rule to lift.
- `commands` (chela#609): the slash commands this session takes as signed `command` frames
  (`status`, `bg`, `skills`, `model`, `tasks`, `orchestrate`, `goal`, `compact`, `retry`).
  Left out without `--approval-channel`.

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

Tail a log human-readably with `jq`:

```bash
tail -f ~/.chela/logs/events-*.jsonl | jq -r '"\(.type) \(.text // .name // .message // "")"'
```

## MCP servers (`~/.chela/config.json`)

MCP servers are configured per name under `mcp_servers`, with a choice of two
transports — exactly one of `command` (stdio child process) or `url`
(MCP Streamable HTTP, chela#516) per entry:

```json
{
  "mcp_servers": {
    "oracle-v3": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://example.test/oracle"]
    },
    "soul-mcp": { "url": "https://example.test/mcp" }
  }
}
```

Both accept the shared optional fields (`args`, `env`, `cwd`, `timeout_secs`,
`autoload`). Set `autoload: false` to prevent a server from connecting unless
explicitly named via `--mcp`; defaults to `true` (backward compatible).
Prefer `url` when the backend already serves MCP over HTTP (e.g. behind
nginx): it connects natively instead of spawning a stdio bridge child per
session, which saves hundreds of MB of RAM across concurrent sessions.
Stdio servers inherit chela's environment except provider, search and Claude
CLI credentials (`OPENAI_API_KEY`, `TAVILY_API_KEY`, `ANTHROPIC_*`,
`CLAUDE_CODE_OAUTH_TOKEN`, …) and any upper-case `*_API_KEY`, `*_ACCESS_TOKEN`,
`*_AUTH_TOKEN` or `*_SECRET_KEY` variable (chela#1300). A server that needs a key must list it in
its own `env`, which is applied after the scrub.

**Children have no MCP servers unless you allowlist them (chela#157).** A supervised child
starts, and is offered tools from, only the servers whose entry sets `"allow_in_children": true`.
The key defaults to `false` for every server and must be a boolean. A child here means a
sub-agent, a ledger worker, the `chela orchestrate` decision process and a `chela supervise`
worker. The rule covers every way a server starts: `autoload`, `--mcp`, `memory_servers` and
`--recall`. The child is not granted the `mcp__<server>__*` tools of any other server. This is a
behaviour change: a child that used an MCP server before needs `allow_in_children: true` on it.
Your own top-level session is unchanged and still starts every server it selects. Allowlist only
servers you are willing to give to a process that reads untrusted text. A server that can start
an agent (for example `codex mcp-server`) gives a child that agent.

ภาษาไทย — **โพรเซสลูกไม่มี MCP server เลย เว้นแต่จะอนุญาตไว้ (chela#157)** โพรเซสลูกที่ถูกดูแลจะเริ่ม server
และได้รับเครื่องมือจาก server เฉพาะตัวที่ตั้ง `"allow_in_children": true` เท่านั้น ค่าเริ่มต้นคือ `false` ทุกตัว
และต้องเป็น boolean โพรเซสลูกในที่นี้คือซับเอเจนต์, worker ของ ledger, โพรเซสตัดสินใจของ `chela orchestrate` และ
worker ของ `chela supervise` กฎนี้ใช้กับทุกทางที่ server เริ่มได้ ได้แก่ `autoload`, `--mcp`, `memory_servers` และ
`--recall` และโพรเซสลูกไม่ได้รับเครื่องมือ `mcp__<server>__*` ของ server อื่น นี่คือการเปลี่ยนพฤติกรรม โพรเซสลูกที่เคย
ใช้ MCP server ต้องตั้ง `allow_in_children: true` ที่ server นั้น เซสชันระดับบนสุดของคุณเองไม่เปลี่ยนและยังเริ่มทุก
server ที่เลือกไว้ อนุญาตเฉพาะ server ที่ยอมให้โพรเซสที่อ่านข้อความไม่น่าเชื่อถือใช้ได้ server ที่เปิดเอเจนต์ได้
(เช่น `codex mcp-server`) จะทำให้โพรเซสลูกได้เอเจนต์นั้นไปด้วย

`chela mcp list` shows arguments, HTTP origins, token presence and environment key names.
`chela mcp list --json --show-paths` also adds each stdio server's configured `command` path (opt-in, JSON only; it can reveal local directories, so keep it out of shared logs).
`chela mcp add NAME` takes `--command COMMAND` (with repeatable `--arg`) or `--url URL`,
plus optional `--autoload true|false`, `--timeout-secs 1..86400`, and `--replace`.
`chela mcp remove NAME` deletes a definition. For HTTP servers, `add --url URL`
accepts `--auth-token-file PATH`: a regular UTF-8 file of at most 8 KiB, not a
symlink. Trailing newlines are stripped; the token is stored in `config.json`.
For a caller that has authorised one specific file, `--auth-token-file-id DEV:INO` and
`--env-file-id DEV:INO` (decimal `st_dev:st_ino`, each requires its file flag) open the path
component by component without following any symlink, then compare the same descriptor's
dev and inode and require a regular file. A symlink anywhere in the path (pass a canonical
path; parent components are opened directory-only), a path ending in `/` or `/.`, a `..`
component, a non-regular file (a socket included) or a different file is refused with exit 2
and a message naming the cause (`symlink in path (not followed)`, `not a regular file`,
`file identity mismatch`, ...); with the id flags an unreadable or missing file also exits 2
(for `--env-file` too). Without the flags behaviour is unchanged. A symlink anywhere in the
path is refused, including system links such as macOS `/tmp`, `/var` and `$TMPDIR`
(`/var/folders/...`), so the caller must pass a canonical (realpath) path. The check binds
the inode, not the content: a hardlink to the same file is accepted, and an in-place edit
of that file after it was authorised is read as is.
`chela mcp check` checks executable paths and HTTP(S) URL syntax in name order.
It does not launch servers, use the network, or support `--probe`.

```sh
chela mcp add playwright --command npx --arg @playwright/mcp@0.0.84 --arg --headless --arg --isolated --arg --browser --arg chromium --autoload false
```

Keep secrets in `env`, not arguments, and keep config and backups private. Edits preserve unrelated JSON values, not formatting; running sessions are unaffected. Other writers can race between final comparison and rename.

| Exit | Errors |
| --- | --- |
| 1 | `check` found an invalid server definition (E0); an `add --env-file` read failure (without `--env-file-id`) or parse failure. |
| 2 | Invalid flags or configuration; the edit was refused, including a file-identity refusal. Token-file errors identify the path and cause (E11); values starting with `-` are invalid for `--command`, `--url`, and `--auth-token-file` (E13). |
| 3 | Config path, lock, concurrent edit, or I/O failure. If directory sync fails after rename, the edit is committed but not confirmed durable: stderr says `config.json updated, but directory sync failed`. |

### Images from MCP tools (chela#10)

An MCP tool result may hold `image` content (a screenshot from a browser server, for example).
chela keeps an image only when its `mimeType` is `image/png`, `image/jpeg`, `image/gif` or
`image/webp`, its `data` is standard padded base64, it is at most 5 MB decoded, and its first
bytes carry the declared type's header (PNG signature and IHDR chunk, JPEG start-of-image and
a marker, GIF header and screen descriptor, WebP RIFF header whose size matches). One result
keeps at most 20 images; later ones become a note unread. The result text the model, the event log, the transcript and the
display see holds `[image: png, 48213 bytes]` where the image stood; an image that fails a check
is `[image omitted: <reason>]` and is dropped. A stdio or SSE MCP response is also bounded by the
4 MiB line limit of the transport, so in practice an image over about 3 MB does not arrive.

The image itself goes only to a model that takes image input, named exactly (a dated
snapshot such as `gpt-4o-2024-08-06` counts as its model): Claude models (`claude-*` except
`claude-1`, `claude-2` and `claude-instant`), OpenAI `gpt-4o`, `gpt-4o-mini`, `gpt-4.1`,
`gpt-4.1-mini`, `gpt-4.1-nano`, `gpt-5`, `gpt-5-mini`, `gpt-5-nano`, `gpt-5.N`, `o3`, `o3-pro`
and `o4-mini`, and `chatgpt-codex/` `gpt-5`, `gpt-5-codex` and `gpt-5.N`. Every other model
(text-only ones such as `o3-mini`, and GLM, DeepSeek, OpenCode, Grok) reads `[image not shown: this model does not take images]`
in its place, never the bytes. Anthropic gets the image inside its tool result; the OpenAI and
Responses formats get it in one user message after the tool results. One request carries at
most 20 images and 15 MB of them, newest first; an older image is replaced by a note.

**Image bytes are not redacted.** The secret redactor runs over the result text, not over the
image: text drawn inside a screenshot (a token on a page, for example) reaches a vision model as
it is. Images are kept in memory for the session only: the session file and the session store
keep the placeholder, so a resumed session has no images. Errored results keep no images.

A session holds at most 15 MB of image bytes. Past that the oldest images are dropped, and their
result says so.

When a provider refuses a request because of its images, chela sends the request once more
without them and warns with the provider's text. After the retry succeeds, those images are not
sent to that model again in this session. A request without images, or one whose answer had
already started to show, is not retried.

## Skills on/off (`chela skills`, chela#45)

`chela skills list [--json]` lists the skills found from the current directory (`.claude/commands` and
`.claude/skills`, up to the repository root) with `enabled`, `source` (`project_commands` or
`project_skills`) and `location` (`cwd` or `parent`), the built-in skills, and `disabled_unknown`
(names on the list that no skill here carries). `chela skills disable NAME` and `enable NAME` switch
one skill off or on (`chela skills import` adds one, see below); `--json` prints exactly one JSON line, and a failure prints
`{"ok":false,"error":"<code>"}` plus one fixed stderr line, never a path or skill text.

The switch is the top-level `disabled_skills` array in `config.json` (at most 256 names). It is **global
by name**, not per project (JSON says `"scope":"global"`), and skill files are never edited. A disabled
name is refused by the `skill` tool (`skill disabled: NAME`) and does not fall back to a built-in skill
of the same name or alias (for example `prp-core:prp-plan`). A chela older than this key ignores it and
keeps every skill on. Built-in skills cannot be disabled; `enable` removes a stale built-in entry from a
hand-edited list. A skill whose name `list` hides (not a plain shape, or key-shaped) cannot be toggled.
Running sessions are unaffected.

### `chela skills import`

`chela skills import <dir|file.md> [--name NAME] [--replace] [--json]` copies one skill into the
current folder's project as `.claude/skills/NAME/SKILL.md` (skills are per project; there is no global
skills directory). A `file.md` becomes `SKILL.md`; a directory must hold a `SKILL.md`, and every regular
file under it is copied with its relative path, except `.DS_Store` (macOS Finder metadata): a regular file of
that exact name with no other hard link is skipped at any depth, and is neither counted in `files` nor in the
limits below. The name is `--name`, else the directory name or file
stem; it must be a plain skill name (`invalid_name` otherwise) and not one of the built-in skills
(`reserved`). Nothing is executed. A symlink anywhere in the source, or in `.claude` or
`.claude/skills` of the target, is refused (`symlink`), never followed; a directory or file swapped for a link while the copy runs is refused too (every file is opened without following links or blocking, and must still be the same file and directory it was when listed). A source file with more than one hard link is refused (`hardlink`). Limits: at most 4 path
components below the source directory, 64 entries (files and directories) and 1 MiB of file bytes
(`too_large`). A source that holds a file that is not a regular file or a directory, a name that is not
printable UTF-8, a `file.md` that does not end in `.md`, or a `SKILL.md` that is not UTF-8 is
`invalid_skill`; apart from `.DS_Store`, nothing is skipped silently. Copied files are mode 0644 and directories 0755.

If the name is taken (a package of that name, or a `.claude/commands` skill of that name at this
level, which would hide the package) the import is refused with `exists`. `--replace` swaps a package
in: the copy is built next to it, the old one is moved aside, the new one renamed in, and only then the
old one removed; where the system can swap two directories in one step it does, so an interrupted run leaves the old skill or the new one. Otherwise a failure puts the old one back, and if it cannot (another import took the name at the same moment) the old copy is kept in `.claude/.chela-import-old-*` and never deleted; a Ctrl-C at the wrong moment on that fallback also leaves it there. Leftover `.chela-import-*` directories are never listed as skills. An import does not change `disabled_skills`: if the
name is currently disabled the result says `"enabled":false` (the text output says so too). `--json`
prints exactly one line, `{"name","location":"cwd","files":N,"replaced":bool,"enabled":bool}`.

| Exit | Codes |
| --- | --- |
| 1 | `not_found` (disable of a name not found here; enable of a name neither found nor listed; an import source that does not exist), `not_toggleable`, `too_many` (the list already holds 256 names), and for `import`: `exists`, `reserved`, `invalid_skill`, `too_large`, `symlink`, `hardlink`. |
| 2 | `usage`, `invalid_name`. |
| 3 | `invalid_config`, `config_locked`, `config_changed`, `io_error`, `home_unresolved`, `cwd_unresolved`. |

A refused `enable` takes no lock and creates nothing (no `CHELA_HOME`, no lock file).

## Model registry (agent-devops#1348)

`--model`, `--fallback`, and interactive `/model <name>` accept registry aliases;
`--fallback` also accepts named chains. `/model --list` displays loaded aliases and
marks paid entries `[paid]`. The registry is read once, never written by chela.
Lookup order: `--model-registry <path>`, then `CHELA_MODEL_REGISTRY`, then
`~/.config/soul-orchestra/models.lastgood.yaml` (honouring `XDG_CONFIG_HOME`).
A missing explicit path is an error; an invalid file warns once and all names
pass through literally. With no file, existing literal model names remain unchanged.
Copy a validated export to another host using `soul-orchestra models export > models.yaml`
or `scp`; the YAML contains no secrets, but each `key_ref` must exist on that host.

## Bash tool confinement (Linux, macOS; Windows below)

A `bash` tool call that asks for filesystem confinement probes the host with a
real capability probe (single-flight; only a `Supported` result is cached for the
process — anything else is re-checked at most every 30 s). When confinement is
unavailable and no operator preset (`--sandbox read-only` / `workspace-write`) asked for
it, the call still runs unconfined, and every such call's tool result carries a
model-visible note naming the reason (`chela: this command ran WITHOUT filesystem
confinement: …`) while stderr warns, skipping a warning whose reason is the same as the
previous one: `chela: WARNING tool call running WITHOUT filesystem confinement: …`. Set
`CHELA_REQUIRE_CONFINEMENT` to refuse such calls instead — a permission-denied error naming
the reason, before the requested command is spawned. On macOS and Windows it also refuses an
unconfined `monitor_start`; on Linux, `monitor_start` without an operator preset does not ask
for confinement, so it still runs. Parsed strict (chela#917):
unset, or `0` / `false` / `no` / `off` (any case, surrounding whitespace ignored) proceeds
unconfined; `1` / `true` / `yes` / `on` refuses; any other value — a typo included —
also refuses (fail closed), naming the unrecognized value and the accepted spellings.
Under an operator preset, unavailable confinement always refuses the call the same way
(Linux and macOS alike); it never falls back to unconfined.

**macOS** (chela#1178, #1228): an operator preset confines `bash` with Seatbelt, through
the root-owned `/usr/bin/sandbox-exec` (a binary that fails that trust check refuses the
call; there is no fallback). Both profiles deny by default and add no network rule, so a
confined command has no network access. It may read the workspace, the system directories
(`/usr`, `/bin`, `/sbin`, `/System`, `/Library` and `/private/etc`, minus `/usr/local/var`,
`/usr/local/etc` and `/Library` `Application Support`, `Preferences` and `Keychains`) and
`/dev/null`, `/dev/zero`, `/dev/random`, `/dev/urandom`, and the root directory `/` itself
(it can be listed; what is under it follows the rules above); nothing else, the home
directory outside the workspace included (file metadata such as `stat` stays readable
everywhere, subject to ordinary file permissions). The workspace grant comes last, so a workspace inside one of the excluded
directories is still readable. `--sandbox workspace-write` may also write the workspace;
`--sandbox read-only` may write only `/dev/null`. `/usr/bin/git` and the other developer
shims load the selected developer directory, and a full Xcode is outside this list, so when
the root-owned Command Line Tools exist (`/Library/Developer/CommandLineTools`) a confined
command gets `DEVELOPER_DIR` set to them (chela#638; a `DEVELOPER_DIR` you set wins). The
confined toolchain is then theirs, not Xcode's: `xcodebuild` and the iOS SDKs are not
available to confined commands. Under `--sandbox read-only` a `git` that succeeds (exit 0)
also prints `git: warning: confstr() failed…` and `git: error: couldn't create cache file
'/tmp/xcrun_db-…'` on stderr; both lines are harmless. With only Xcode installed and selected,
`git` still fails in a confined command: install the Command Line Tools. The workspace is
resolved first and must not be `/`. The backend is used only after a probe shows on this host that both profiles
confine (a read and a write outside the workspace are denied, the workspace reads and,
for `workspace-write`, writes); the verdict is cached like the Linux one. The probe itself
runs `sandbox-exec` with `/bin/sh` (and the `/bin` tools its script calls) on a scratch
directory. When the probe fails, a call under either preset is refused before the
requested command is spawned, naming the reason (the probe's own processes may already
have run). With no preset (or `--sandbox
danger-full-access`) a call runs unconfined: stderr warns as above (`chela: WARNING tool
call running WITHOUT filesystem confinement: filesystem confinement not requested for this
call`), and `CHELA_REQUIRE_CONFINEMENT` set to a refusing value such as `1` refuses it
instead (parsed as above). A subagent watches its
parent (kqueue `NOTE_EXIT`) and exits with its process groups when the parent dies by any
means, as `PR_SET_PDEATHSIG` does on Linux. `chela --interactive --approval-channel` is
offered only to a chela signed with hardened runtime, see [The approval channel on
macOS](#the-approval-channel-on-macos).

**Windows** (chela#1178): nothing confines `bash`. A call under `--sandbox read-only` or
`--sandbox workspace-write` is refused before the requested command is spawned (fail
closed). Any other call is not confined: if it starts, it runs unconfined, stderr warning as
above (``filesystem confinement unavailable (requires Linux with `unshare`)``), and
`CHELA_REQUIRE_CONFINEMENT` refuses it instead. Each `bash` command is created suspended;
chela then creates a kill-on-close job object, assigns the command to it, and resumes the
command's one thread only after that assignment succeeded. If any of those steps fails, the
call fails and chela does not resume the command. Termination is best effort: chela calls
`TerminateProcess` on it (if the command cannot even be opened, nothing is terminated),
closes the job if one was created, and then gives the command a short grace period to be
collected. When the termination failed or was not attempted, or the command was not
collected in time, the error says the refused command may still exist. On a timeout or
cancel chela calls `TerminateJobObject`; if that fails, it falls back to closing the job
handle, relying on kill-on-close to end the members. That fallback counts as done once the
job is removed from chela's registry, even if closing the handle itself fails (that error
is only logged to chela's stderr), so the result says the process tree could not be
terminated and descendants may still exist only when `TerminateJobObject` failed and no job
was registered for the command (#1235). The job handle is also closed when the call ends.

## Intent nudge (`CHELA_INTENT_NUDGE`)

Plain `chela --interactive` text sessions ask the model for one short sentence of intent
before a batch of tool calls; `agent/` models, `-p`, stream-json and framed sessions never
get it. `CHELA_INTENT_NUDGE=0` (or `false` / `off` / `no`, any case) turns it off; any other
value keeps it on, with a warning at startup.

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

## Session search

`chela sessions` searches past sessions through the FTS5 index already kept on
`messages.plain_text`. It opens the store read-only and never creates a session, a log
or any other file.

```bash
chela sessions list [--all-cwd] [--json]
chela sessions search <query> [--all-cwd] [--raw] [--limit N]
chela sessions show <id> [--all-cwd] [--full]
```

`list` prints at most 50 sessions, newest first, one line each: id, last update, directory and
the start of the first prompt, at most 240 bytes. `--json` prints one array on stdout (`[]` when
there is nothing to list); each object has `id`, `updated_at`, `cwd`, `model`, `status`,
`dir_missing`, `task_count` and `first_prompt`. Notes go to stderr. After a compaction the first
prompt can be chela's own summary or notice.

By default only sessions whose directory is the one you invoked chela from are
visible, including `/tmp` and `/private/tmp` for the same directory. `--all-cwd`
includes every directory and prints each hit's cwd. Each query term is quoted, so the
search is literal; `--raw` passes FTS5 syntax through, and a syntax error exits 1
with `invalid search query` and no SQL text. Snippets are at most 24 tokens and every
printed line is at most 240 bytes. `show` prints each message up to 2 KiB unless
`--full`. Printed ids, cwd,
snippets and messages go through the display redactor (control and bidi characters,
credential shapes, registered secrets). Continue with the printed
`chela --continue <id> --result chela-continue-<id>.json` (any writable path; one-shot continuation; plain `chela --continue`
resumes the latest session interactively).

The directory you invoke chela from is read once, at the start. If it cannot be read or
resolved (deleted, not a directory, a parent without permission), `list`, `search` and `show` exit 1
with `cannot read the current directory: <kind>` or `cannot resolve the current directory:
<kind>` before any hit is examined; `--all-cwd` does not use it. A hit whose stored directory
cannot be read is skipped: stderr gets one line with the count and the error kinds (never a
path), and stdout's last line reads `N hits (M skipped)`. When every hit was skipped, `search`
exits 1. When `--limit` stops the search while rows remain unexamined, both say `at least M`.
A store that cannot be read exits 1 with `could not read the session store`, not `invalid
search query`.

A session whose stored directory no longer exists is never in this directory, so the default
view does not list it. `search` instead prints one stderr line, `N session(s) with a missing
directory are hidden from this view; use --all-cwd to see them` (`at least N` when `--limit` stops
the search with rows unexamined), and `show <id>` of such a
session exits 1 with `session directory missing (use --all-cwd)`. With `--all-cwd`, `search`
lists it with `(dir missing)` after its id and the last line reads `N hits (M dir missing)`;
`show` prints `--- (dir missing) ---` before its messages.

ภาษาไทย — `chela sessions` ค้นเซสชันเก่าผ่านดัชนี FTS5 ที่มีอยู่แล้วบน
`messages.plain_text` โดยเปิดฐานข้อมูลแบบอ่านอย่างเดียว และไม่สร้างเซสชัน ไฟล์ล็อก
หรือไฟล์อื่นใด

```bash
chela sessions list [--all-cwd] [--json]
chela sessions search <คำค้น> [--all-cwd] [--raw] [--limit N]
chela sessions show <id> [--all-cwd] [--full]
```

`list` แสดงเซสชันไม่เกิน 50 รายการ ใหม่สุดก่อน รายการละหนึ่งบรรทัด: id, เวลาที่อัปเดตล่าสุด, ไดเรกทอรี
และต้นของ prompt แรก ไม่เกิน 240 ไบต์ `--json` พิมพ์อาร์เรย์เดียวทาง stdout (`[]` เมื่อไม่มีรายการ)
แต่ละออบเจ็กต์มี `id`, `updated_at`, `cwd`, `model`, `status`, `dir_missing`, `task_count` และ
`first_prompt` หมายเหตุต่าง ๆ ออกทาง stderr หลัง compaction prompt แรกอาจเป็นบทสรุปหรือประกาศของ chela เอง

ค่าเริ่มต้นเห็นเฉพาะเซสชันที่ `cwd` ตรงกับไดเรกทอรีที่เรียก chela `--all-cwd`
รวมทุกไดเรกทอรีและแสดง cwd ของแต่ละรายการ แต่ละคำถูกใส่เครื่องหมายคำพูดจึงค้นตามตัวอักษร
`--raw` ส่งไวยากรณ์ FTS5 ตรง ๆ ถ้าไวยากรณ์ผิดจะจบด้วยรหัส 1 พร้อมข้อความ
`invalid search query` และไม่พิมพ์ SQL ตัวอย่างข้อความไม่เกิน 24 โทเคน `show`
แสดงแต่ละข้อความไม่เกิน 2 KiB เว้นแต่ใส่ `--full` id, cwd, ตัวอย่าง และข้อความที่พิมพ์
ผ่านตัวกรองแสดงผล (อักขระควบคุม, bidi, รูปแบบรหัสลับ และความลับที่ลงทะเบียนไว้)
ทำต่อด้วย `chela --continue <id> --result chela-continue-<id>.json` ที่พิมพ์ไว้ (ใช้ path ที่เขียนได้ก็ได้) (`chela --continue` เฉยๆ จะต่อเซสชันล่าสุดแบบ interactive)
ไดเรกทอรีที่เรียก chela ถูกอ่านครั้งเดียวตอนเริ่ม ถ้าอ่านหรือ resolve ไม่ได้ (ถูกลบ, ไม่ใช่ไดเรกทอรี,
ไม่มีสิทธิ์ในไดเรกทอรีแม่) `list`, `search` และ `show` จบด้วยรหัส 1 พร้อม `cannot read the current directory: <kind>`
หรือ `cannot resolve the current directory: <kind>` ก่อนตรวจผลใด ๆ (`--all-cwd` ไม่ใช้ค่านี้) ผลที่อ่าน
ไดเรกทอรีที่บันทึกไว้ไม่ได้จะถูกข้ามและนับ: stderr หนึ่งบรรทัดบอกจำนวนและชนิดข้อผิดพลาด (ไม่พิมพ์ path)
และบรรทัดสุดท้ายของ stdout เป็น `N hits (M skipped)` ถ้าทุกผลถูกข้าม `search` จบด้วยรหัส 1
ถ้า `--limit` หยุดการค้นขณะยังมีแถวที่ไม่ได้ตรวจ
จะบอก `at least M` ฐานข้อมูลที่อ่านไม่ได้จบด้วยรหัส 1 พร้อม `could not read the session store`
ไม่ใช่ `invalid search query`

เซสชันที่ไดเรกทอรีที่บันทึกไว้ไม่มีอยู่แล้วไม่มีทางเป็นไดเรกทอรีนี้ มุมมองค่าเริ่มต้นจึงไม่แสดง `search`
พิมพ์ stderr หนึ่งบรรทัดแทน `N session(s) with a missing directory are hidden from this view; use
--all-cwd to see them` (เป็น `at least N` เมื่อ `--limit` หยุดการค้นขณะยังมีแถวที่ไม่ได้ตรวจ) และ `show <id>` ของเซสชันแบบนี้จบด้วยรหัส 1 พร้อม `session directory missing
(use --all-cwd)` เมื่อใส่ `--all-cwd` `search` แสดงเซสชันนั้นโดยมี `(dir missing)` ต่อท้าย id และบรรทัด
สุดท้ายเป็น `N hits (M dir missing)` ส่วน `show` พิมพ์ `--- (dir missing) ---` ก่อนข้อความ

## Task ledger view

```bash
chela tasks list [--status S] [--batch B] [--queue Q] [--limit 1..1000] [--all-cwd] [--json]
chela tasks show <id> [--all-cwd] [--json]
chela tasks cancel <id> [--reason TEXT] [--actor NAME] [--force] [--all-cwd]
```

`chela tasks list` and `chela tasks show` read the task ledger in `sessions.db` read-only
(never create, write or lock it). `list` prints `id status attempt/max batch dedupe_key age`, newest first (default 50);
`show` adds the spec, the result and the events. Only tasks submitted from this directory
(canonical path) are visible unless `--all-cwd`. A lease token or an event payload is never
printed, and every printed string goes through the display redactor. The one exception is
`gate_request` in `show --json`, present only while the task is blocked on a request a
supervisor gate asked a human about: `point` (`dispatch`, `accept` or `irreversible`),
`dispatch_id`, `reason` and `by` (the rule's reason and the gate that asked) and `repeat`;
an irreversible request adds `tool`, `action`, `command`, `approvable` and either
`command_sha256` (the full digest, only when approvable) or `unapprovable_reason`. These are a
fixed list of fields of that one ledger row, each string through the redactor, and nothing
else of the payload; a field that is missing or not text is `null`. `approvable` is what
`tasks approve` itself would answer, so a command the redactor would change is shown changed,
with `approvable: false` and no digest. A request whose recorded human verdict is not an allow
(a deny whose re-queue failed) also has `approvable: false` and no digest. A store without a
ledger prints `no task ledger in <path>` on stderr: exit 0 for `list` (which also prints `no task ledger`
on stdout in text mode, `[]` with `--json`), 1 for `show`.
Any other failure (unreadable cwd, half-present ledger, a read or write error) exits non-zero
with the failing step and its redacted cause on stderr.

`chela tasks approve <id> [--actor NAME] [--all-cwd] [--repeat] [--expect-request ID [--expect-sha SHA256] [--expect-point POINT]]` and `chela tasks deny <id> [--reason TEXT]
[--actor NAME] [--all-cwd]` open the store read-write (no schema creation) and act on a task
blocked at a gate point (`awaiting_approval:gate:<point>:<dispatch_id>`, where `<point>`
is `dispatch`, `accept`, or `irreversible`). They record one human `gate_decision` ledger event
(idempotency key `gate:human:<point>:<blocked dispatch id>`, actor/reason sanitized and
capped at 200 bytes, both the reason and the actor passed through the display redactor,
actor defaulting to `$USER` then `operator`) and re-queue the task. The task must belong to the current canonical
cwd unless `--all-cwd` is given, as for `show`. The first verdict wins: a later contrary
verdict is refused (exit 1, no write) and does not re-queue the task; repeating the same
verdict is idempotent (`already re-queued`). The blocked-state check and `unblock` are
separate statements (no wrapping transaction): `unblock` itself is guarded on `blocked`, and
the supervisor checks that Dispatch and Accept approvals name the dispatch ID of the latest
block across all gate points. Irreversible approvals match the latest Irreversible block:
a later Dispatch block does not supersede them. A Dispatch approval lets the worker launch.
Accept approval resolves only the result saved for the approved dispatch, without launching
another worker. An older Accept block with no saved result cannot approve a rerun's result.
Resolving a saved Accept result uses no attempt (it is given back as `unblock` does, so a resolved task may show the given-back attempt), so if the lease is lost before the terminal write, the task re-queues and the next lease finishes the same saved result instead of failing it `lease_exhausted`. A resolution whose terminal write keeps failing is retried after each lease expiry, with no worker launch, until it commits or the task is cancelled (`chela tasks cancel`).
A denial of the latest gate block fails the task
with `gate_denied:human:<reason>` without launching a worker. Any other status or blocked
reason is refused with no write. Irreversible approval authorizes one exact command in a later dispatch.

`approve --expect-request <dispatch_id>` approves only the request that was read: the value
is the `dispatch_id` of `gate_request` (32 lowercase hex characters), and an irreversible
request also needs `--expect-sha <command_sha256>` (64 lowercase hex characters). When the task is by now
blocked on another request (another dispatch id, or another digest), queued after another one, or no longer
blocked when the event is to be written, the command refuses: it prints
`the request changed; read it again with chela tasks show <id>` and exits 1. Three refusals
are about the request that was named, so reading it again would not help, and each has its own
line (exit 1): an irreversible request named without a digest prints `an irreversible request
needs --expect-sha <digest from chela tasks show <id> --json>`; a digest given for a `dispatch`
or `accept` request prints `--expect-sha applies to an irreversible request; this one is
<point>`; and a request that is not approvable prints `irreversible request not approvable:
<reason>`, as without the flags. Every one of these refusals writes nothing and leaves the
task as it is. The values are compared with the ones the human event is written from,
and with these flags the event and the re-queue are each written only while the task is still
blocked with the reason that was read, checked inside the write's own transaction; without
the flags `approve` works as before. The event and the re-queue are two transactions. If the
task moves on between them, the allow for the named request is in the ledger (written by this
command, or found already recorded) but the task is not re-queued, and the command prints
`approved the named request, but the task had already moved on; nothing was re-queued — read
it again with chela tasks show <id>` and exits 1: the exit code is the same as the refusal's,
the line tells them apart. A ledger error at the re-queue (`could not unblock the task: …`, for
example a live lease) leaves the recorded verdict in place as well, and the line says so. An
error before that, while the verdict is written (`could not record the human verdict: …`), writes
nothing and exits 1. A `dispatch` block and an
`accept` block can have the same dispatch id: `--expect-point <point>` (`dispatch`, `accept` or
`irreversible`, the `point` of `gate_request`; only with `--expect-request`) names the point too,
and a task blocked at another point by then is the same refusal (`the request changed`). The flags
are refused on `deny` and `cancel`, and a value of another shape is a usage error. Repeating them after the same request was approved answers
`already re-queued`; there `--expect-sha` is also compared with the digest of the recorded
allow, and another digest is the refusal. The answer to a repeated approve with `--expect-request`
depends on when it runs: `already re-queued` (exit 0) while the task waits in the queue after the
approval, also when another command queued it at the same moment, and a line with exit 1 while a
worker has the task, after it finished, or when it is blocked on another request. Without the
flags, a task blocked on another request has that new request approved.

`chela tasks cancel <id>` recovers a task stuck in a non-terminal state. It records one
`X -> cancelled` ledger transition with its event (actor `human:<actor>`, defaulting as for
`approve`; the sanitized, redacted `--reason`, default `cancelled by human`, is also the task's
`reason`). `queued` and `blocked` tasks are always cancellable. A `leased` or `running` task is
cancelled only when its lease has expired, or with `--force` (a lease with no recorded expiry
also needs `--force`); a live lease is refused with exit 1 and no write. A forced cancel does
not kill the worker: the supervisor sees the lost lease at its next heartbeat or completion,
cancels the worker and discards its result. `done` and `failed` tasks are refused (exit 1);
cancelling a `cancelled` task is a no-op (exit 0). The same cwd scope as `approve` applies.
The liveness check is part of the cancel's own SQL statement, so a heartbeat or re-lease in
between cannot turn it into a forced cancel; the loser of a concurrent double cancel reports
`already cancelled` and exits 0. Usage errors exit 10 like the other `tasks` commands.

ภาษาไทย — `chela tasks list` และ `show` อ่าน task ledger ใน `sessions.db` แบบอ่านอย่างเดียว (ไม่สร้าง ไม่เขียน
ไม่ล็อก) `list` แสดงงานละบรรทัด ใหม่สุดก่อน (ค่าเริ่มต้น 50) `show` เพิ่ม spec ผลลัพธ์ และ event
เห็นเฉพาะงานที่ส่งจากไดเรกทอรีนี้เว้นแต่ใส่ `--all-cwd` ไม่พิมพ์ lease token หรือ payload ของ event
และทุกข้อความผ่านตัวกรองแสดงผล ถ้ายังไม่มี ledger จะพิมพ์ `no task ledger in <path>` ทาง stderr แล้วจบด้วย
รหัส 0 สำหรับ `list` (โหมดข้อความพิมพ์ `no task ledger` ทาง stdout ด้วย) และ 1 สำหรับ `show` ความล้มเหลวอื่น (อ่าน cwd ไม่ได้, ledger ไม่ครบ, อ่าน/เขียนผิดพลาด)
จบด้วยรหัสไม่เป็นศูนย์ และพิมพ์ขั้นตอนที่ล้มเหลวพร้อมสาเหตุ (ผ่านตัวกรอง) ทาง stderr
ส่วน `approve`/`deny` เปิด store แบบอ่าน-เขียน (ไม่สร้าง schema) เขียนหนึ่ง human `gate_decision` event
กับหนึ่ง transition `blocked` เป็น `queued` โดยมีขอบเขต cwd เดียวกับ `show` เว้นแต่ใส่ `--all-cwd`
verdict แรกชนะ verdict ที่ขัดแย้งถูกปฏิเสธโดยไม่เขียนอะไร reason ผ่านตัวกรองแสดงผลก่อนบันทึก
และการตรวจสถานะ blocked กับการ `unblock` เป็นคนละคำสั่ง (ไม่มี transaction ครอบ) โดย `unblock`
ถูกตรวจ `blocked` เอง ใช้ได้กับ gate `dispatch`, `accept` และ `irreversible` โดยการอนุมัติต้องระบุ dispatch id
ของ block ล่าสุดจากทุก gate สำหรับ Dispatch และ Accept ส่วน Irreversible ใช้ block ล่าสุดของ gate นั้น
เช่น Dispatch block ที่มาทีหลังไม่ลบล้างการอนุมัติ Irreversible การอนุมัติ Accept ใช้ได้เฉพาะผลที่บันทึกไว้
ของ dispatch ที่อนุมัติโดยไม่รัน worker ซ้ำ การปฏิเสธ block ล่าสุดทำให้งานล้มเหลวโดยไม่เปิด worker
การ resolve ผล Accept ที่บันทึกไว้ไม่ใช้ attempt (คืน attempt แบบเดียวกับ `unblock` จึงอาจเห็น attempt ที่คืนแล้วในงานที่ resolve เสร็จ) ถ้า lease หลุดก่อนเขียนสถานะสุดท้าย งานจะกลับเข้าคิวและ lease ถัดไปจบด้วยผลเดิมแทนการล้มเหลวเป็น `lease_exhausted` ถ้าการเขียนสถานะสุดท้ายยังล้มเหลวต่อเนื่อง จะลองใหม่ทุกครั้งที่ lease หมดอายุ (ไม่เปิด worker) จนสำเร็จหรือถูก `chela tasks cancel`
ส่วน `cancel` ยกเลิกงานที่ค้างอยู่: `queued`/`blocked` ยกเลิกได้เสมอ ส่วน `leased`/`running` ต้อง lease หมดอายุแล้วหรือใส่ `--force` (บันทึกเป็น event โดยมี actor `human:<actor>`)

## Orchestrator mode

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

Rerun the same file with the same worker to resume a batch. Changing membership,
attempt limits or even whitespace inside a recorded spec requires a new batch ID.
Worker binding checks dispatch history only: the worker can change before the first
dispatch, and editing a named worker's binary or model affects undispatched work.
Dispatch is one at a time per process unless you pass `--max-parallel` (below). A second `chela orchestrate --batch` on the same
batch (canonical directory and `batch_id`) is refused before intake with exit `2` and
`another chela orchestrate is driving batch ID (lock PATH); not driving`. The guard is an
advisory `flock` on `orchestrate-locks/` next to `sessions.db`, held for the life of the
process and released by the OS on exit or crash, so no lock goes stale. It assumes a local
filesystem; other batches and `--report` are not affected. Exactly-once evidence concerns terminal **ledger transitions**, not external
effects: reclaiming an expired lease can run the worker again.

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
| `1` | Startup failure or foreign-worker preflight refusal (before intake). |
| `12` | `--no-commands` refused the work folder (`protected_work_folder`), before intake. |
| `10` | Internal error, including five consecutive status read failures or an empty scope after intake. A report write or render failure after settlement also returns `10`, overriding the settled exit code. |
| `7` | Settled with a gate waiting for a human, even if another task failed or is stuck. |
| `1` | Settled with a stuck, failed, or cancelled task and no gate wait. |
| `0` | All tasks done. |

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
  `latest_reason`, `latest_detail` (the stored one-line summary of the latest result, redacted; only for a task that failed with it, else `null`),
  `latest_reported_cost`, `cost_partial`. Cost contains `usd`,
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

**Gate scope.** For `in-process`, chela gates dispatch, result acceptance, and recognized Git/GitHub CLI commands in `bash`/`monitor_start` (a command-text check); it checks agent launches lexically in `bash`, `monitor_start`, and skill `run`, and refuses native delegation tools in supervised children (see [Irreversible actions in supervised children](#irreversible-actions-in-supervised-children)). For `exec-claude` and named foreign workers, chela gates dispatch and result acceptance only, not tool calls inside Claude.

### From an interactive session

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
- A finished batch prints `[orchestrate] batch ID exited N` before the next line you type; until
  then it stays an unreaped process (at most one per started batch). Run files in
  `orchestrate-runs/` are not pruned.

The child runs in its own session, with this session's environment minus the same startup and
grant keys every supervised child loses, and no `CHELA_INPUT_EVENTS`; nothing is added. Its
stdout and stderr go to `orchestrate-runs/` next to `sessions.db` (directory `0700`, files
`0600`). It outlives `/exit`: `/exit` lists the running batches and `kill -TERM -PID` stops one.
A session started with `--sandbox`, `--policy`, `--profile`, `--mcp`, `--no-gh`,
`--no-user-instructions`, `--proactive` or under an attended parent refuses `/orchestrate`, because the batch builds its worker context from
configuration defaults and would be wider than the session; run `chela orchestrate` from a
shell instead. A `--batch` path must be a regular file. A wake turn or a pasted text with any line break is never read as this command.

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

When a provider error line reads `<provider> returned <status>: <body>` and the body is a JSON
object with a message (`error.message`, `detail` or `message`), the terminal and the `error`
event show that message in place of the body (`codex returned 400 Bad Request: <message>`): the
first 300 characters, then `…` if it is longer. The message is taken from the line after it was
masked, so it shows nothing the whole line did not show; a cut that falls in a `[REDACTED:…]`
mark keeps the mark whole, then ` …`. The line is shown whole, as before, when the body is not
such JSON (plain text, HTML, a body cut short at 64 KiB) or when the message's own string is
spelled with JSON escapes (`\"`, `\n`, `\u…`). The line is masked once for the credential scrub,
the registered-secret redaction and the JSON-escaped spelling (`sk\u002dant…`, a key split by an
escaped zero-width space, a registered value written as `\u…` escapes), and the terminal line
shows the same text as the `error` event. Both are checked against the text the release before
this one showed: when either would show any run of characters the old one did not, both show the
old text, with the JSON-escaped spellings masked on it (the whole text masked as
`[REDACTED:unaligned]` when a piece would still show); there the two can differ, as they
did before (for example in invisible characters, or in what is masked next to one). The early
stderr line (before the terminal is set up) shows the same text as the terminal line, and a
credit refusal shows a fixed sentence of chela's own, with no text of the provider. The text that retry and compaction
decisions read is the whole body in every case. A line longer than 4,000 characters (a very
large body) is cut after redaction to its first 3,500 characters, a count of what was left out
and its last 500 characters, and a provider status with no name (`529`) or an empty body reads
`... returned 529 (provider overloaded) — the provider sent no message`; a 403 on the final
retry says access was refused rather than that authentication failed.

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

### Issue intake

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

### Operator gate file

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

### Approved PRD amendments and sampled evidence

Items 1–5 and 7–11 are **amended (approved 2026-12-20, see [#219](https://github.com/gobikom/chela/issues/219))**. Approval records the revised scope; it does not close the linked follow-ups.

1. `--issues` intake is built as team-only by default ([Issue intake](#issue-intake)); there is no other tracker intake. Tracked in [#253](https://github.com/gobikom/chela/issues/253).
2. Restart is verified by a fresh-process report that joins task, dispatch, budget observation and mail rows by dispatch id (`orchestrate_report_restart_x7_contract`, `orchestrate_report_mail_absent_on_old_store`). The mail join reads the `mail_dispatch` side table, written in the same transaction as the mail row; bodies and dedupe keys are never read. Producers are the supervisor nudge and `--mail-to` on `chela orchestrate` and `chela supervisor run`; without them a batch reports `mail: 0 rows joined`. Bridge: [#266](https://github.com/gobikom/chela/issues/266); join scope: [#254](https://github.com/gobikom/chela/issues/254).
3. The worker catalog is under `$HOME/.chela`, not `$CHELA_HOME`.
4. Compaction belongs to P6 conversation tests; the orchestrate loop has no conversation to compact.
5. Path tracing is Linux/`strace` only. Inherited exceptions include a native child's `models.lastgood.yaml`, the default `agents_dir`, and the foreign child's non-isolated HOME. Linux evidence was captured on 2026-12-21 (see [Acceptance index](#acceptance-index)); history in [#250](https://github.com/gobikom/chela/issues/250).
6. **Not an amendment.** B3 observed the native irreversible gate-wait branch: the loopback fixture reaches a gate wait (exit `7`), then denial and resume fail the task (exit `1`) without another dispatch. It does not prove approval across native configurations.
7. There is no CLI recovery for `stuck`; `chela tasks cancel` ([#255](https://github.com/gobikom/chela/issues/255)) cancels a stuck task but does not retry it.
8. Concurrent drivers of one batch are unsupported, not rejected. Follow-up: [#256](https://github.com/gobikom/chela/issues/256).
9. Worker binding uses dispatch history only; catalog edits affect undispatched work.
10. Custom-gate wiring is built as an operator rule file ([Operator gate file](#operator-gate-file)) and I3 composition is re-proven through `chela orchestrate` (`orchestrate_gate_*`). Orchestrate is the root of the chain (`chain` is `[]`); nested supervised trees and parent-supplied gates remain unsupported. Tracked in [#257](https://github.com/gobikom/chela/issues/257).
11. I5 is inherited only; mail is a notification channel, not task state.

Other limits: no task-follow mode, per-task worktrees, or `tasks submit`. `chela supervisor run` has no `--max-parallel`.
Duplicate keys inside `caps` keep the last value, as in dispatch. Reported budget observations
are best effort and unavailable inside the foreign harness.

### Acceptance index

Inherited tests below are pinned to `9317fb174ea78f58d0c15607816b8eebba3c58b6` (P7-a).
The index reflects the scope **amended (approved 2026-12-20, see [#219](https://github.com/gobikom/chela/issues/219))**.
The process tests sample behavior; this is not a full I1–I6 acceptance claim.

| Area | Evidence |
| --- | --- |
| I1 | `orchestrate_acceptance_five_tasks_kill_restart`: five inert tasks, with SIGKILL and reclaim/re-lease of task 3; one terminal transition per task. `orchestrate_report_restart_x7_contract` is the amended restart test (task, dispatch, budget and mail joined in a fresh process). |
| I2 | `p4c3_t6_paid_budget_config_refuses_exec_claude`, `p4c3_t7_host_policy_paid_budget_refuses_exec_claude`, `p4c3_t8_budget_env_key_refuses_exec_claude`, `p4c3_t9_confinement_required_refuses_exec_claude`, `p4c3_t15_config_task_budget_usd_refuses_exec_claude`, `p4c3_t16_config_budget_max_output_tokens_refuses_exec_claude`; capability tests `p4c1_t5_foreign_restricted_tools_narrowed`, `p4c1_t16_narrow_tools_call_refuses_foreign`, `p4c1_t18_foreign_run_budget_env_refused`. |
| I3 | `t03_one_deny_wins`, `t04_deny_beats_need_human`, `t05_need_human_beats_allow`, `t06_error_is_deny_with_gate_id`, `t07_panic_is_deny_and_does_not_unwind`, `p5b_t9_panicking_gate_refuses`; the separate conversation approval timeout is covered by `an_undecided_plan_times_out_unapproved`. `gate_wait_exit_7`, `deny_resume_terminal_no_relaunch`, `approve_resume_done_with_grant` use an injected worker. `orchestrate_acceptance_native` is the separate B3 loopback sample of the gate-wait branch (item 6, not an amendment). P5-d is merged separately from the P7-a evidence pin; custom-gate wiring and I3 composition through the CLI: `orchestrate_gate_dispatch_deny_refuses_before_spawn`, `orchestrate_gate_most_restrictive_rule_wins`, `orchestrate_gate_accept_need_human_waits_then_approve_resumes`, `orchestrate_gate_native_deny_rule_restricts_beyond_default`, `orchestrate_gate_native_allow_rule_cannot_relax_irreversible`, `orchestrate_gate_file_refusals_leave_no_trace` (item 10, [#257](https://github.com/gobikom/chela/issues/257)); nested parent chains stay unsupported. |
| I4 | `orchestrate_acceptance_five_tasks_kill_restart` checks absence of legacy roots in a fresh sandbox. `orchestrate_acceptance_trace` is a manual Linux check requiring `strace`; Linux evidence was captured on 2026-12-21 at v1.59.0 (`5cde1f3`) and passes (trace block below). The static guard is `crates/chela/tests/i4_no_legacy_coupling.rs`. |
| I5 | Inherited: `mail_dispatch_table_installed_idempotently` (the `mail_messages` SQL is unchanged by the side table), `send_with_dispatch_stamps_side_row_in_same_txn`, `send_duplicate_reuses`, `crash_points`, `b10_failed_turn_no_ack_then_next_turn_delivers`, `b31_b32_b33_compaction_drop_or_keep`. |
| I6 | `orchestrate_scope_line_and_labels`, `orchestrate_quiet_keeps_scope`, `dispatch_started_records_worker_kind`, `dispatch_started_records_worker_label`. Labels describe selected workers; scope messages do not prove every tool call is gated. |
| P6 compaction/digest | Inherited: `shadow_payload_carries_sanitized_digest`, `shadow_request_and_session_identical_to_off`, `digest_error_does_not_block_compaction`, `held_write_lock_does_not_stall_digest_or_compaction`, `on_appends_framed_digest_block_to_request_tail`. No forced compaction in P7. |

Run the manual trace on Linux with `strace` on `PATH`:

```sh
CHELA_TRACE_DUMP=/abs/path/trace.txt cargo test -p chela --test orchestrate_cli orchestrate_acceptance_trace -- --ignored --exact
```

The test is ignored by default on every platform; an explicit run fails if its
prerequisites are missing. P5-d (`55cc87c8`) is the merged main parent, separate from
the P7-a evidence pin above.

Linux evidence (chela#250 item 3), captured on 2026-12-21 at v1.59.0 (`5cde1f3`) on Linux 6.8
x86_64 with strace 6.8: the test passes (1 passed, 2.35s). `CHELA_TRACE_DUMP` wrote 49 sorted
paths, summarized here with the random temp dir as `<tmp>` and the process id as `<pid>`:

```text
<tmp>/batch.json
<tmp>/chela-home/{config.json,sessions.db,sessions.db-journal,sessions.db-shm,sessions.db-wal}
<tmp>/chela-home/orchestrate-locks/<hash>-rel.lock
<tmp>/home/.chela/config.toml
<tmp>/{spawned,stub}
<tmp>/tmp/chela-subagent-<pid>-{0..4}/{prompt.md,stderr.log,stdout.log}
```

The other paths are outside the sandbox: `/dev/null`, `/dev/urandom`,
`/etc/ld.so.cache`, `/etc/ld.so.preload`, `libc.so.6`, `libgcc_s.so.1` and `libm.so.6` under
`/lib/x86_64-linux-gnu`, `/proc/self/{cgroup,fd,maps}`, the cgroup `cpu.max` reads
(`/sys/fs/cgroup/cpu.max`, `/sys/fs/cgroup/user.slice/cpu.max`,
`/sys/fs/cgroup/user.slice/user-1000.slice/cpu.max` and
`.../user-1000.slice/<session>.scope/cpu.max`), `/tmp` itself, and `.`.

Observation: in this run every path outside system locations (`/dev`, `/etc`, `/lib`, `/proc`,
`/sys`, `/tmp` itself and `.`) is under the test's own temp dir. The dump records each traced
call's first path argument only, so it does not separate reads from writes. The list is the
paths the traced process tree opened or touched in one run, not a proof for other inputs.

Relevant merges on that base: P2 `d589b12` (dedupe), `a22708c` (drain/compaction),
`ca7fc1d` (child mail); P4 `1f8847b` (admission), `4120be1` (exec worker), `30f725a`
(foreign supervisor), `9a240f9` (legacy-root isolation); P5 `14d6cea` (composition),
`3690b3a` (supervisor gates), `035748e` (human verdict), `69f95ed` (irreversible gate),
`2e46bcb` (report/block), `92cd5ee` (exact-command grant); P6 `e64d496` (digest),
`82936af` (compaction), `d6fd50e` (prompt digest), `d81b3f8` (ledger watch).

## Supervisor run

```bash
chela supervisor run [--cwd DIR] [--queue NAME] [--worker in-process|exec-claude|NAME] [--claude-bin ABS] [--once] [--max-tasks N] [--idle-exit-secs S] [--poll-ms MS] [--nudge-after-secs S --nudge-max N] [--mail-to SESSION_ID]
```

`--mail-to SESSION_ID` mails each accepted (`done`) result to that session, as `chela orchestrate
--mail-to` does. The session must exist in the supervised cwd; this is checked before any task is
leased, and a bad id exits 2. The mail is labelled and fenced as untrusted data. A worker summary
is already cut to at most 500 characters, before the 2048-byte cap of the mail applies. Each
result is mailed at most once, also across restarts. A mail that cannot be sent prints `[chela]
supervisor: task N output not mailed (TOKEN)` and is not retried; the result stays in the ledger
and the supervisor goes on. Results finished by another supervisor that runs without the flag are
never mailed.

The `orchestrate:` queue prefix is reserved for `chela orchestrate`; `supervisor run` rejects it.
The default worker is `in-process`; `--claude-bin` is required for the built-in `exec-claude`
worker and not allowed with other choices.

`chela supervisor run` drives `Supervisor::tick` and leases tasks from the task ledger
(`sessions.db`) for `--cwd` (canonicalized and made the process cwd before children and the ledger
resolve; with `in-process` the session root is pinned at the same point, before the sandbox
resolves, while `exec-claude` and named workers resolve confinement first and pin the session
root afterwards) and `--queue` (default `default`; 1..=256 bytes).
With `in-process`, it uses `InProcessWorker` and the same `SubagentContext`/ceiling the
interactive path computes for subagents. `exec-claude` and named workers use the foreign
worker path. The command exits 0 on a normal exit, 130 on a terminal signal (SIGTERM/SIGINT;
an active dispatch gets a 30 s grace), 2 on invalid arguments or supervisor loop configuration,
1 on startup failures (including invalid file or environment config), and 10 on an internal error.
`--once` stops after the first outcome (or an empty queue), `--max-tasks N` (1..=10000), and
`--idle-exit-secs S` (1..=86400) stop the loop; `--poll-ms MS` (50..=60000) is the idle poll.
`--nudge-after-secs S` (1..=86400) and `--nudge-max N` (1..=100) must be given together: either
one alone is a usage error (exit 2). With both, a running child that reports no progress for S
seconds is nudged at most N times per dispatch. Each nudged attempt logs one redacted stderr line,
`[chela] supervisor: task <id> nudged (n=<n>, outcome=<token>)`, and records one `nudge` ledger
event with the same `n` and closed `outcome` token (`delivered`, `unsupported`, `failed`).
Outcomes are tokens only and never carry worker text. With neither flag, no nudge is attempted
and no `nudge` event or nudged line is emitted.
With `ExecWorker`-launched children (`exec-chela`), a nudge is a mailbox message: the child writes
its persisted session id to the per-dispatch `session-id` file the parent named in
`CHELA_SESSION_ID_FILE` (once, create-new, 0600, never following or overwriting), and the parent
mails the fixed text `[supervisor nudge <n>] no progress seen recently. Continue the task, or
finish and report your result.` to that session with dedupe key `nudge:<dispatch_id>:<n>`. The
child reads mail at its next turn boundary, never mid tool call; mail is a notification, not
authority. A child that never reaches a turn boundary is not interrupted. In-process workers have
no delivery yet and record `unsupported`.
The supervisor child ceiling is deliberately narrower than the interactive one (fail-closed):
MCP-discovered tool names and `msg_send` are not included.

### Irreversible actions in supervised children

In ledger-supervised sessions, `bash` and `monitor_start` check the entire command line
for Git or GitHub CLI names, including quote-split names and globs that could match them.
Glob matching over-approximates: any bracket expression (POSIX classes included) counts as
one arbitrary character that may close at any later `]`, an extglob group such as `@(...)`
counts as any text, and an unclosed bracket or group counts as a mention. When the line
mentions either, every simple command must be a supported Git operation, a supported GitHub
CLI read, or an approved text or filesystem utility. `cp`, `mv`, `rm` and `ln` count as
approved only where the sole mention is a glob, never beside a literal git/gh name, and only
if no glob word can expand to a name starting with `-` (a planted `--target-directory=...`
file): the word must begin with a literal character other than `-` (`cp a ./*`, `rm -f src/*`,
`cp a a*`, `cp 'a[' b`) or follow a `--` marker that is not itself the value of `-t`, `-S` or another value-taking option (`cp -- a *`; `cp -t -- *` stays denied). Bare `cp a *`, `rm -f *` and
`cp a *.rs` stay denied. The same rule covers an unclosed `[`; `make *` and `tar czf x *` stay denied because a planted file
name can inject their options. Shell wrappers, environment assignments
(including `printf -v`), and unrecognized shell syntax on such lines are denied. Output
redirects are denied on mentioning lines except `>/dev/null`, `1>/dev/null`, `2>/dev/null`,
`&>/dev/null`, `2>&1`, and `1>&2`, and one more: a line that is a single allowlisted `git`
command may send stdout or stderr to a literal file with a plain `>`, `1>` or `2>` (not
`>>`, `>|`, `&>`, a glob, or a quoted target). The target must be a relative ASCII path: no leading `/`
or `~`, no `..` component, no component that (ignoring case and trailing dots or spaces) starts
with `.git` or is `gitconfig`, no `GIT~1` short name, and no git/gh piece such as
`.config/git/config`. Only a read-only subcommand is covered: `status`, `log`, `diff`, `show`,
`rev-parse`, `rev-list`, `ls-files`, `ls-tree`, `cat-file`, `blame`, `describe`, `shortlog`,
`merge-base`, `name-rev`, `for-each-ref`, `show-ref`, `count-objects`, `check-ignore`,
`check-attr`, and `branch` with only listing flags; `reset`, `clean`, `clone`, `init`, `gc`
and the rest keep the redirect denied. Never redirect beside another command, and `gh`
redirects stay denied. Such a line can still plant a file that looks like a git directory
or config (for example `git show <rev>:cfg > d/config`); a later command that uses it is the
config-driven residual tracked by #233. Relative targets such as `config`, `hooks/x`, `HEAD` or
`info/exclude` are allowed too; they matter only when the cwd is a bare repository or git
directory (the same residual).
Input redirects from files are allowed. `fetch` accepts an unquoted refspec glob whose word
starts `refs/` or `+refs/` (`git fetch origin +refs/heads/*:refs/heads/*`), but only at a refspec
position: after the repository and before any option, never as the repository itself. `@{N}`, `@{-N}`,
`@{u}`, `@{upstream}` and `@{push}` are accepted as plain text (`git show HEAD@{1}`).
Command substitution stays denied, including in `-m "$(...)"`. GitHub CLI downloads and
file-output options (`-O`, `--output`, `-D`, `--dir`) are not allowlisted, nor is
`git archive -o`, nor are `git apply`, `git am`, `--unsafe-paths`, or `gh auth status -t`.
Words that name a `.git`, `.gitconfig`, `.gitmodules` or `.gitattributes` path component
(also their Windows short names `GIT~1`, `GITCON~1`, `GITMOD~1`, `GITATT~1`, in any case),
and `--pathspec-from-file`, are denied on such lines (a glob component with no literal `.`, such as `*` in
`./*` or `src/*`, cannot match a dot-directory without `dotglob`, so it is not such a word), except that the single value of
`-m`, `-am`, `--message` or `--message=` (before `--`) on `commit`, `tag`, `merge`, `stash push`
and `notes add` is message text, so `git commit -m "fix .git/ paths"` is allowed. That does not
apply when `-m` is itself the value of the option before it (`git commit -F -m .git/x`).
`--pathspec-from-file` is matched by abbreviation too (`--pathspec-from=l`). Git's global `--git-dir` and `--work-tree` options are denied on such lines too; this blocks
the common ways to write hooks or configuration but not all of them (see below). Git, gh
and the approved utilities must be bare names resolved through `PATH`: a path-qualified
command such as `./git`, `r/cat` or even `/usr/bin/git` is denied on such lines. Expect
denials for ordinary mixes such as `git status && cargo test`: run them as separate commands. To commit a multiline message, write it to a file and use
`git commit -F <file>` instead of command substitution.

A denial returns `irreversible_requires_human:<action>` to the model and records policy ID
`gate.irreversible`, even if normal policy or session approval would allow the call.

This is a command-text check, not a shell sandbox. It inspects one command line at a time.
It cannot see a file the child wrote in an earlier command (a hook, `.git/config`,
`.git/info/attributes`, a script or a helper on `PATH`) that a later
allowlisted Git command then runs, for example through `core.fsmonitor`, `core.pager` or a
merge strategy. Global config (`~/.gitconfig`, `~/.config/git/config`) is not on that list for
supervised children, whose Git environment ignores it (see below); it still applies to a Git run
outside that environment. It does not inspect host environment or external configuration. It does not
detect text built at run time with no literal Git/gh name after quote removal and glob
matching, such as `$'\x67it'`, `g$''it`, `g$()it`, `g{i,}t` or `{g,x}it`, or tools that
reach GitHub without those names (`hub`, `curl` to the API). It does not detect a directory
in the repository, or one created earlier or by a `git clone` in the same line, that is shaped
like a Git directory (`HEAD`, `objects/`, `refs/`, `config`): Git treats it as a repository,
and its configuration runs on `git -C <dir> fetch` or `ls-remote`. A follow-up change
hardens the Git environment of supervised children against some of these configuration paths (#233).
Ordinary sessions, non-command tools, and foreign workers (`exec-claude`) are not covered.
For an eligible request such as `git push`, the supervisor blocks the task. Inspect the
exact command with `chela tasks show <id>`, then run `chela tasks approve <id>` or
`chela tasks deny <id> --reason ...`. `--actor` is recorded, not authenticated. Approval is
one-shot and bound to the new dispatch, tool, action and SHA-256 of the exact command.
Only `command` (string), `timeout` (unsigned integer), `description` (string) and
`run_in_background` (boolean) may accompany a granted Bash call. An explicit JSON `null` for
`timeout`, `description` or `run_in_background` is accepted as that field being absent; `null` for
`command` or any other key is still refused. Extra fields or invalid
value types cause refusal without spending the child-side grant.
The grant environment variable (`CHELA_IRREVERSIBLE_GRANT`) is removed from hook, verify and MCP
stdio children; an MCP server's own configured `env` is applied afterwards and still applies.
One approval covers one command in one rerun of the whole task. If a previous dispatch
of this task started with a grant for the same tool, action and command digest, `tasks show`
marks the request as a repeat (`irreversible_repeat: true` with `--json`). The ledger cannot
prove the command actually ran. Approving a repeat may run it again, so `tasks approve`
refuses a new repeat approval unless you explicitly pass `--repeat`.
Unproven commands, `monitor_start`, and commands that need redaction or normalization
cannot be approved. `gh pr merge` remains denied by ordinary policy. An approved push still
runs under the hardened supervised Git environment: the credential helper is cleared and
terminal prompts are disabled. An HTTPS push that needs the helper therefore fails, and the
approval is still spent because the child takes it before running the command.

A crash or launch failure after consumption burns the approval; a child that exits before
writing a result can lose its report. Exact text does not bind command effects (for example,
scripts, aliases or variables). The single-use guarantee assumes operator-configured launchers
(such as hooks, MCP or LSP servers) do not forward the approval context to another Chela process.

#### Agent launches in supervised children

For an otherwise policy-allowed model tool call at the `bash`, `monitor_start` or skill-`run` boundary of a ledger-supervised worker, chela detects the lexical agent-launch shapes listed in R2-2 and turns them into an Irreversible request. Only the single bare direct shape is approvable. Shapes not listed in R2-2 are residuals, even when an agent name is visible: other shell grammar, expansions, interpreter payloads, unmodelled launchers, renamed binaries and worker-written scripts. An approval lets one eligible `bash` invocation run whose command text, tool and action match exactly. It does not bind other JSON fields such as timeout or description, the binary's identity, or the number of processes. The native delegation tools `agent`, `agent_send` and `msg_send` are refused for supervised workers.

**Detected shapes (R2-2, as updated by later hardening):**

`agent_spawn` requires a single command starting with a bare lowercase name (`chela`,
`claude`, `codex`, `opencode`, `gemini` or `aider`), with no leading assignments or
redirects. Tokens are separated by ASCII spaces. Arguments must be plain words or
printable ASCII single-quoted literals. Redirects must be self-contained literal tokens,
such as `<in`, `<&3`, `>out`, `>>out`, `2>&1` or `3>log`. Lists, double quotes,
comments and fd-qualified input redirects are never eligible. `monitor_start` cannot
receive a grant.

Unproven shapes include path-qualified and mixed-case launches, assignment prefixes,
command lists, quoted or escaped command names, and agent names passed to recognized
launchers in the same simple command (such as `env`, `bash -c`, `time`, `timeout`,
`xargs`, `npx`, `caffeinate`, `script`, `gtimeout`, `unbuffer`, `ionice`, `chrt`,
`taskset`, `flock`, `arch` or `systemd-run`), and to `cargo run|r` (flagged on purpose, including `cargo run -p chela -- --help`,
because it launches the agent binary), `npm exec|x`,
`pnpm exec|dlx`, `yarn exec|dlx`, `bun x` or `pipx run`. Like `time` and `nice`, these
launchers scan every argument, so `caffeinate -i cargo test -p chela` is unproven too. Also unproven: an agent name in
one stage of a pipeline whose later stage is a shell reading commands from stdin
(`echo 'chela -p x' | bash`); `xargs` in such a pipeline when its command word, or the word after its wrappers, is the
replacement string or `$0`, or when only wrappers (`xargs env`) are given, so stdin
supplies the program (a bare `xargs`, which runs `echo`, is not flagged); and
`hash -p` with an agent name on either side. After a recognised shell (`sh`, `bash`, `dash`, `zsh`, `ksh`, `mksh`), command-string
scanning is switched off for later words only when the whole prefix is unambiguous: option
clusters of known letters (no digits), `-o`/`+o` (and `-O`/`+O`, except in zsh where they
take none) followed by an option name (`[A-Za-z0-9_][A-Za-z0-9_.-]*`),
`--rcfile`/`--init-file` followed by a plain path that does not start with `-` or `+`, a few
known long options (`--norc`, `--posix`, …), or a lone `--`, followed by a plain operand. A
plain word has no `$` or backtick, and an unquoted one only uses `[A-Za-z0-9_./:@%+,=-]`, so
a quoted glob is accepted as a literal file name while an unquoted `*`, `?`, `{`, `~` or `\`
makes the word ambiguous. Option letters that take an argument in some shell (mksh `-T`,
ksh93 `-R`) are not known letters. Then the operand is the command string under `-c` (and
for `ksh`, whose ksh93 runs it, always) and every later word, such as a `-lc` after a script
operand, after `--` or after the command string, is positional and not scanned. Any other
word before that point makes the prefix ambiguous: a lone `-` or `+`, digits in a cluster,
an unknown letter or long option, an option without a name or with a dash-led argument, an
empty or expanded word. Every word from the first ambiguous one on is then scanned as a
command string, and a pipeline stage that is such a shell is assumed to read stdin, so
these shapes stay unproven as before, or stricter. The evidence
check also covers package names, bounded literal and brace expansions, and possible
glob matches in command words or launcher arguments. Unsupported grammar (including
unquoted `${…}`) uses a conservative line-wide check. Inert arguments on simple
non-launchers, such as `cargo test -p chela`, are not agent launches.

This is a lexical Bash check, not an OS execution boundary. Residuals, with the reason each
stays undetected:

- Interpreter payloads (`python -c`, `perl -e`, `node -e`, scripts piped to an interpreter):
  a name test would flag rename refactors such as `perl -pi -e 's/chela/x/' f`.
- Names that are not on the command line (in a file or variable fed to a shell or `xargs`,
  such as `cat names | xargs -I{} {}`): there is no agent token to find.
- Renamed or copied binaries: a rename cannot be told from a deploy copy such as
  `cp target/release/chela ~/bin/chela`.
- Other launchers that wrap ordinary project commands (`uv run`, `poetry run`, `watch`,
  `parallel`, `su -c`, `docker run`) and global options that take a value before a
  subcommand (`cargo --manifest-path p run`): a name test would flag ordinary dev loops
  or needs a parser per tool.
- Plain `/bin/sh` grammar, other shell expansions, exotic shell options that take an
  argument, and worker-written scripts.

Known over-blocks that stay unproven: a glob argument that could name an agent
(`bash ./check.sh ch?la`), and a later shell word in the same command re-arms
command-string scanning (`bash ./x.sh bash -lc 'ch?la'`, needed for
`find -exec bash … -exec sh -c …`).

The legacy Git/gh check can veto approval even when those names appear only in an agent
prompt. Put that prompt in a file or leave Git/gh words off the launch line. Other
accepted conservative cases include `timeout 600 cargo test -p chela`, `command -v claude`,
`time cargo test -p chela`, `grep $'chela\t' f`, `echo $'chela\n'`,
`find ./chela -name x`, and `grep -F ${PATTERN:-foo; claude is a label} README.md`:
these are unproven even though they do not launch an agent.

An approved nested agent runs **unsupervised**. Foreign workers are gated only at
Dispatch and Accept (I6). Human-approved proposal replay and operator-configured MCP
server startup or explicitly allowed MCP tools are outside this check. Root gate audit
rows emitted by `record_gate` include `chain: []`; older rows missing the key can be
interpreted the same way. Nested supervised trees and parent gate routing are not supported.

### Git environment for supervised commands

`bash` and `monitor_start` skip login profiles and remove relative and empty `PATH` entries
for ledger-supervised children. Git 2.38 or later is required for the complete hardening,
including refusal of implicit bare-repository discovery. Chela checks the first `git` on the
supervised `PATH` and runs it on the host to read its version only if it is root-owned, not
writable by group or others, and outside the workspace, and every parent directory up to `/` is
root-owned and not writable by group or others (a sticky directory such as `/tmp` is allowed); the
launcher binaries (`unshare`, `sh`, `sandbox-exec`) get the same parent check. If that Git is missing, untrusted or older
than 2.38, Chela sends a "could not verify Git 2.38 or later" note to the operator (stderr or the
TUI note queue, not the model) once per resolved Git, before launch, so it is delivered even if
the launch is refused or fails. A user-owned Git such as Homebrew's is never run and always gets
that note.
Chela disables filesystem hooks via `core.hooksPath` and overrides fsmonitor, pager, editor,
SSH, and credential helper settings. It disables automatic signing (`commit.gpgsign`,
`tag.gpgsign`, `push.gpgSign`), pins `gpg.program`, `gpg.openpgp.program`, `gpg.ssh.program`,
and `gpg.x509.program`, and sets `gpg.ssh.defaultKeyCommand` to an empty value. The
`interactive.diffFilter` setting is pinned to `/bin/cat` so `git add -p` still works with color
enabled and without `cat` on `PATH`; `core.pager` and `GIT_PAGER` stay `cat`, which Git treats as
"no pager" and never runs. A host without `/bin/cat` cannot use colored `git add -p` in a
supervised command.
System, global and XDG Git config are ignored for supervised children
(`GIT_CONFIG_NOSYSTEM=1`; `GIT_CONFIG_GLOBAL=/dev/null`, which also replaces the XDG config), and
so is the system attributes file (`GIT_ATTR_NOSYSTEM=1`); the global attributes file is pinned to
`/dev/null`. For example, a system-wide or global (e.g. `git lfs install`) Git LFS filter no longer applies.
The classifier refuses `--separate-git-dir` for `git init` and `git clone`.
Local file and plain-path transports, `git://`, and `ext` are refused; only HTTPS, HTTP,
and SSH transports are allowed. No operator Git identity is imported: Git still needs an
identity supplied by the repository or environment for commits.

This is defense in depth, not a Git sandbox. In-tree attributes are honored. The environment
overrides do not neutralize `.git/info/attributes` or repo-local external diff, textconv,
filter, merge driver, submodule update, and alias settings. Repo-local config-based hooks
(`hook.<name>.command`), help viewers (`man.<tool>.cmd` and `browser.<tool>.cmd`, and likewise `man.<tool>.path` and
`browser.<tool>.path`, which a repo-local value can point at a program that `git help -m` runs),
archive format commands (`tar.<fmt>.command`), and per-token trailer commands
(`trailer.<token>.cmd`) also remain in effect.
The command-text classifier remains responsible for rejecting Git config overrides on the
command line. Tools that do not invoke Git are outside this hardening.

### Foreign Claude workers

Built-in and named foreign Claude workers run `claude -p` unconfined with `AllowAll`,
regardless of the startup policy. Chela gates dispatch and accept only. The in-process
limits `max_iterations`, `max_output_tokens`, `provider_call_budget_secs`,
`CHELA_MAX_ITERATIONS`, and `CHELA_MAX_OUTPUT_TOKENS` do not apply to these workers.
Valid settings are reported by key only.

Known limit: on macOS the foreign child has no parent-death mechanism; Linux uses `PDEATHSIG`.

One worker is selected for the whole run. The default (`in-process`) needs no worker file.
Use `--worker exec-claude --claude-bin /absolute/path/to/claude` for the built-in foreign worker,
or put a named entry in the operator’s `$HOME/.chela/workers.toml` (not `$CHELA_HOME`):

```toml
[[worker]]
name = "claude-review"
kind = "exec-claude"
bin = "/absolute/path/to/claude"
model = "sonnet" # optional; a task's own model takes precedence
```

Select it with `chela supervisor run --worker claude-review`. Do not also pass `--claude-bin`.
The catalog is read only for named workers. On Unix, `$HOME/.chela` must be a real directory
(a symlinked or dangling `~/.chela` is refused with exit 1) owned by the current user and not
writable by group or others. `workers.toml` must be a regular file, not a symlink, with the same
owner and mode rules. Each catalog `bin` (after symlink resolution) and its directory must be
owned by the current user or root and not writable by group or others; for example, a `0775`
`~/.local/bin` is refused until you run `chmod go-w` on it. The exact check is
`mode & 0o022 != 0` (a group or other write bit) → refused, for `~/.chela`, `workers.toml`,
each `bin` and its directory. A non-unix host refuses named workers outright
(`workers.toml requires a unix host`). Keep the host home and the configured
executable under operator control, outside child-writable directories.
`--claude-bin` (on `supervisor run` and `orchestrate`) uses the same rule as a catalog `bin`, checked once at start-up: the resolved binary (after symlink resolution) and its immediate parent directory must each be owned by you or root and not writable by group or others, and the binary must be an executable regular file. Further ancestors are not checked (same as catalog worker bins), so keep the binary under directories only you can write. A refusal exits 2 and names the flag and the path you gave. Compatibility: a binary in a group-writable install directory (for example `/usr/local/bin` with mode `2775`, or an npm global prefix created under umask `0002`) is refused; run `chmod g-w` on that directory, or point `--claude-bin` at a copy in a private directory. The in-process `agent/` provider's `CLAUDE_BIN` and `PATH` lookup is not covered by this rule.
Only `exec-claude` entries are supported. Names are 1–32 lowercase ASCII letters, digits or
hyphens, starting with a letter or digit, and cannot be built-in names. The executable must
resolve to a regular file and have an execute bit on Unix. Named workers use the same foreign
admission checks as `exec-claude`, including refusals when confinement or a run cap is required.
On `supervisor run --worker exec-claude|NAME`, config-load warnings and the registered-secrets
note print after admission; a refusal prints only its one line.
A missing entry exits 2; an invalid catalog exits 1 before the supervisor opens its store.

## Operator mailbox

```bash
chela msg send --to <session-id> [--from L] [--key K] [--all-cwd] (<body> | -)
chela msg list [--pending|--state S] [--limit 1..1000] [--all-cwd] [--json]
chela msg show <id> [--all-cwd] [--json]
chela msg cancel <id> [--all-cwd]
```

`send` queues mail for a session id (`-` reads stdin; `--from` defaults to `$CHELA_AGENT_ID`,
else `operator`; a repeated `--key` returns the same id). `list`/`show` read `sessions.db`
read-only and see only mail sent from this directory or to one of its sessions unless
`--all-cwd`. Only `show` prints the (redacted) body; `list` marks `stranded` a pending row no
active successor can pull. `cancel` follows the same visibility and stops future pulls only.

`send` accepts a recipient only in this directory: a session that does not exist and one in another
directory fail the same way (`no such recipient session`, exit 1, so a send cannot probe for ids);
`send --all-cwd` lifts that rule and marks the mail cross-directory, so the recipient pulls it
whatever its directory. Failures exit non-zero naming the step, never as "no mail": exit 1 for a
store or mailbox problem, 10 when the output cannot be written. A missing `sessions.db` (`send` does
not create it) exits 1 with `no session store at <path>`; a `sessions.db` that has no mailbox schema
exits 1 with `could not read the mailbox` from `list` and `show`, which open the store read-only and
never create one.

A subagent whose parent has a session store gets a `msg_send` tool (`body`, optional `key`; no recipient): its mail goes only to that parent and arrives at the parent's next turn boundary as `[chela mail #<id> from <sender> nonce=<N>]` … `[/chela mail <N>]`. The nonce is the boundary. Each drained mail message starts with a framing line that says so, whatever the system prompt. Header-like text and the harness's own markers in a body, or `[`, `]` and `=` in a sender, are escaped with `⟦`. Sends are rate limited (30 a minute per sender); a busy store says to retry (with the same `key` if one was given). A parent that offers `agent` warns at startup when `tool_tiers` would refuse its children's `msg_send`.

ภาษาไทย — `chela msg` ส่ง/ดู/ยกเลิกข้อความถึงเซสชัน `list`/`show` อ่านอย่างเดียวและเห็นเฉพาะข้อความของไดเรกทอรีนี้
เว้นแต่ใส่ `--all-cwd` เนื้อหาแสดงเฉพาะใน `show` ผ่านตัวกรอง `cancel` ใช้กฎการมองเห็นเดียวกันและหยุดเฉพาะการดึงครั้งต่อไป
`send` ใส่ข้อความถึง id เซสชัน (`-` อ่านเนื้อหาจาก stdin; `--from` ค่าเริ่มต้นคือ `$CHELA_AGENT_ID` ถ้าไม่มีใช้ `operator`;
`--key` ซ้ำจะได้ id เดิมกลับมา) ผู้รับต้องเป็นเซสชันในไดเรกทอรีนี้ เซสชันที่ไม่มีอยู่และเซสชันในไดเรกทอรีอื่นให้ผลเหมือนกัน
(`no such recipient session` จบด้วยรหัส 1 เพื่อไม่ให้เดา id ได้) `--all-cwd` ปลดข้อจำกัดนี้และทำเครื่องหมายว่าเป็นข้อความข้ามไดเรกทอรี
ผู้รับจึงดึงได้ไม่ว่าอยู่ไดเรกทอรีใด `list` ขึ้น `stranded` กับแถว pending ที่ไม่มีเซสชันที่ยัง active
ในสายผู้สืบทอดดึงได้ ความล้มเหลวจบด้วยรหัสที่ไม่ใช่ 0 พร้อมบอกขั้นตอน ไม่เคยแสดงเหมือน "ไม่มีข้อความ": รหัส 1 เมื่อ store หรือ mailbox มีปัญหา
รหัส 10 เมื่อเขียนผลลัพธ์ไม่ได้ ไม่มี `sessions.db` (`send` ไม่สร้างให้) จบด้วยรหัส 1 พร้อม `no session store at <path>`
ถ้า `sessions.db` ไม่มีสคีมา mailbox `list` และ `show` (เปิดแบบอ่านอย่างเดียว ไม่สร้างสคีมา) จบด้วยรหัส 1 พร้อม `could not read the mailbox`
ซับเอเจนต์ที่พาเรนต์มีที่เก็บเซสชันได้เครื่องมือ `msg_send` ส่งข้อความถึงพาเรนต์เท่านั้น และถึงพาเรนต์ที่ขอบเทิร์นถัดไปในบล็อกที่มีรั้ว nonce

## Ping-reply mailbox

`agent_send`, `await_reply`, `ping_reply` and the delegation callback's reply file share ONE
mailbox root, fixed once at startup: `$HOME/.task-state/ping-reply` (the cross-tool `/ping`
convention; replies live in `<root>/<caller>/<id>/reply.md`). `CHELA_HOME` is not used for
it. With `--hermetic` the root is `<scratch>/task-state/ping-reply`. A subagent inherits its
parent's root through the render-owned `CHELA_SUBAGENT_PING_REPLY_ROOT` env key; a parent
whose mailbox is off, or whose root is gone, still spawns the child, with no mailbox.

Reply paths must be absolute and inside the root; a `~` path is not expanded and is refused.
If HOME is unset, relative, has a `..` or a symlinked component, or the root cannot be made,
the mailbox is off: one startup warning names the cause, and every mailbox tool refuses
naming it. A root deleted mid-session is not re-created: restart chela or recreate it.
Reply files are written through a temp file and renamed into place, never partially. A reply
file that is refused or fails is never silent: the inject to the sender ends with
`reply-file: refused (<kind>)`, `failed (<kind>)` or `not written (<kind>)`. A written reply
is injected unchanged (no suffix), so a chela sender's duplicate-reply check still matches it.
`await_reply` treats a zero-length `reply.md` as not there yet. No writer in chela ever replaces
a `reply.md`: the delegation callback and `ping_reply` publish through a temp file with a
no-replace link, so any `reply.md` already there, empty or not, is refused (`refused (exists)`,
naming the file) and left as it is. A non-empty one is another writer's real reply and is kept;
an empty one is another writer's file, possibly mid-write, or a failed writer's leftover: look at
it, remove it and re-send, or deliver the reply by hand. This is the same rule on every OS.

Exit status 11 (`reply-undelivered`): the run itself completed (`done`) but its delegation
callback could not write its reply file (or reach the caller at all), so the caller never got
the reply. The acceptance check stays passed (the work is done), and stderr names the cause and
the status. Only a plain `chela -p` one-shot can exit 11 (its `--result` file then says
`completed` with `exit_code` 11). A plain `--interactive` session, a framed `--session-dir`
session and a proactive `--proactive-max-wall` run never exit 11: they print the same
`reply-undelivered` line without a status. A run that did not complete (stopped, interrupted,
blocked or failed) keeps its own code (1, 2, 3, 4, 5, 6, 7, 8, 9, 10), and a panic exits 101,
never 11. Treat 11 as "the work is done, deliver the result".

ภาษาไทย — `agent_send`, `await_reply`, `ping_reply` และไฟล์ตอบกลับของ delegation callback ใช้
mailbox root เดียวกันที่กำหนดครั้งเดียวตอนเริ่ม คือ `$HOME/.task-state/ping-reply` (ไม่ใช้
`CHELA_HOME`) โหมด `--hermetic` ใช้ `<scratch>/task-state/ping-reply` ซับเอเจนต์รับค่าจากพาเรนต์
ผ่าน `CHELA_SUBAGENT_PING_REPLY_ROOT` ถ้าพาเรนต์ไม่มี mailbox ซับเอเจนต์ยังเริ่มได้แต่ไม่มี mailbox
path ตอบกลับต้องเป็น absolute และอยู่ใน root (`~` ไม่ถูกขยายและถูกปฏิเสธ) ถ้า mailbox ปิด จะมีคำเตือน
หนึ่งบรรทัดบอกสาเหตุ และทุกเครื่องมือปฏิเสธพร้อมสาเหตุ ถ้า root ถูกลบระหว่างเซสชันจะไม่สร้างใหม่เอง
ไฟล์ตอบกลับเขียนแบบ temp แล้ว rename จึงไม่ค้างครึ่งไฟล์ ถ้าไฟล์ไม่ได้ถูกเขียน (ถูกปฏิเสธหรือล้มเหลว)
ข้อความที่ inject ถึงผู้ส่งจะบอกเสมอ ส่วนคำตอบที่เขียนสำเร็จจะ inject แบบเดิมไม่มีส่วนต่อท้าย
`await_reply` ถือว่า `reply.md` ขนาดศูนย์ยังไม่มา
ไม่มี writer ใดของ chela เขียนทับ `reply.md`: callback และ `ping_reply` เขียนผ่านไฟล์ temp แล้ว publish
แบบ no-replace link ดังนั้น `reply.md` ที่มีอยู่แล้ว ไม่ว่าว่างหรือไม่ จะถูกปฏิเสธ (`refused (exists)` พร้อมชื่อไฟล์)
และไม่ถูกแตะ ใช้กติกาเดียวกันทุก OS
exit status 11 (`reply-undelivered`): งานจบ (`done`) แต่ callback เขียนไฟล์ตอบกลับไม่ได้ (หรือติดต่อผู้เรียกไม่ได้เลย)
ผู้เรียกจึงไม่ได้รับคำตอบ acceptance check ยังผ่านเพราะงานเสร็จแล้ว และ stderr บอกสาเหตุ
เฉพาะ `chela -p` แบบ one-shot เท่านั้นที่ออกด้วย 11 ส่วน `--interactive`, `--session-dir` และ `--proactive-max-wall`
ไม่เคยออกด้วย 11 การจบแบบไม่สำเร็จอื่นใช้รหัสเดิม และ panic จบด้วย 101 ไม่ใช่ 11

## License

MIT OR Apache-2.0. Private during incubation (decision 2026-07-24).

## Hooks

Configure hooks in the `hooks` object of the chela config. `PreToolUse` and
`PostToolUse` take a `tool` name (or `*`), optional `match` regex, a `command`
array, optional `timeout_secs` (default 5, bounded to 30) and optional
`fail_mode` (`closed` or `open`). Tool hooks receive `CHELA_TOOL` and
`CHELA_EVENT`; `PreToolUse` receives the tool input on stdin and can deny on
nonzero exit, while `PostToolUse` receives `{input, output, is_error}` and is
advisory. No hook (tool or compaction) inherits provider API keys: the shared
`CREDENTIAL_ENV_KEYS` list (including `CLAUDE_CONFIG_HOME`) and every `ANTHROPIC_*`
variable are removed, as for `bash` (unlike `bash`, `CHELA_*` variables are kept).

`PreCompact` hooks use `matcher: "manual" | "auto"` instead of `tool`/`match`;
omit `matcher` to run for both. The stdin JSON contains
`hook_event_name: "PreCompact"`, `trigger`, `session_id` (empty without a
store), `cwd`, `custom_instructions` (empty for auto) and `transcript_path`,
plus `ledger_digest` when that mode is `shadow` or `on` (see below).
`transcript_path` names a Claude-Code-shaped JSONL snapshot of the recent
conversation (the last 64 user/assistant messages, text blocks only — tool
calls and results are left out — at most 256 KiB), written mode 0600 under
`${CHELA_HOME}/compact-transcripts/` (a 0700 directory) for this attempt only:
the same file is passed to `PostCompact`, and it is removed when the attempt
ends, whatever the outcome; a file left by a killed process is swept after
24 hours. It is `""` when the session has no text yet or the file could not be
written — the latter is reported as a `compact_transcript_unavailable` notice
with the reason. The environment sets
`CHELA_EVENT=PreCompact` and `CHELA_TOOL=compact`. On a nonzero exit, the block
reason is the hook's first stderr line, or a fixed fallback string
(`"blocked by PreCompact hook (no reason given)"`) when stderr is empty —
stdout and the exit code itself are never read. The reason is then stripped of
control and bidi characters and capped at 512 characters before it reaches
stderr, the TUI, or any other consumer, the same treatment every other
off-process string gets before reaching a terminal.

| Trigger | Default on hook failure | Explicit `fail_mode` |
| --- | --- | --- |
| Manual | Block compaction | `open` proceeds; `closed` blocks |
| Auto | Warn and proceed | `closed` blocks; `open` proceeds |

When a hook exits nonzero but `fail_mode` (or the auto default) proceeds
anyway, chela reports it as `compact_veto_overridden` with the hook's reason;
`compact_hook_failed` means only that the hook could not run (spawn error,
timeout). When both happen in one attempt, `compact_hook_failed` is reported and
its reason also carries the overridden veto. A fail-closed block outranks both,
and its reason carries any earlier infra failure or overridden veto after
`; earlier: `. When several hooks fail, every reason is kept, joined with `; `:
each is clipped to 72 characters with a `…`, at most three are listed, and the
rest are counted as `(+N more)`, so the 512-character cap never drops one
silently.

### `ledger_digest` (`off` | `shadow` | `on`)

`"ledger_digest": "off" | "shadow" | "on"` in `config.json`, or `CHELA_LEDGER_DIGEST`
(the env wins; an empty value in either place means unset). The default is `off`: the hook JSON is
unchanged, the model request is unchanged, and the task ledger is never opened. In `shadow` mode every
compaction adds a `ledger_digest` field to the `PreCompact` and `PostCompact` stdin, built once per
attempt from the task ledger of the session's canonical working directory; nothing is added to the
model request or the session, so a hook can compare it with its own task state. `on` does everything
`shadow` does and also appends the ledger digest to the model request as its own framed block in the
request tail, after the goal and task state. The block goes only into the per-request provider tails
(Anthropic, OpenAI-compatible, Codex): the `agent/` subprocess's spawn-time system prompt excludes it
(that prompt is frozen at spawn and carries task state only); the compaction hook JSON still carries
its own `ledger_digest` field (in the hook stdin). It is
recomputed at most once per user turn and once
per compaction (never per loop iteration), is never written into `TaskState` or the session store,
and its inner text is at most 4096 bytes: the fixed framing line (the facts are data, not
instructions), then `now_ms=<epoch ms>`, then the sanitized digest text. The prompt block is cut at
the last newline with `(truncated: prompt cap)` appended when longer; the digest text inside it
carries its own, separate cap and ends in `(truncated: digest cap)` when the digest itself was cut.
The block is fenced by
`[chela ledger digest nonce=<N>]` … `[/chela ledger digest <N>]`, where `<N>` is the first 16 hex
digits of the SHA-256 of the inner text, so a forged closer inside a queue name or reason cannot
end the block. When the digest cannot be made, `on` renders the fixed line
`ledger digest unavailable: <kind>` so silence never reads as "no tasks". Hermetic runs force `off`
and say so on stderr.

```json
{"ledger_digest": {"text": "queue q: blocked=1\n  blocked #1: waiting for review\n",
                   "queues": 1, "in_flight": 0, "expired_unreclaimed": 0, "truncated": false}}
```

`text` is bounded and stripped of control, bidi and zero-width characters, but it is worker-written
text: treat it as untrusted and never echo it into a prompt outside the framed block above. `in_flight` counts leased and running
tasks. With no ledger tables or no tasks the digest is present and empty (`"queues": 0`). If the
digest cannot be made the field is `{"error": "<kind>"}` with a fixed kind (`no_session_store`,
`cwd_unresolved`, `invalid_cwd`, `missing_db`, `permission`, `locked`, `readonly_wal`, `corrupt`,
`cannot_open`, `disk_full`, `io_failure`, `other`, `inconsistent`, `unreadable_field`, `clock`, `sql`, `io`,
`store`, `ledger`),
so an absent field means only that the mode is off. A failure never blocks compaction; it is
reported as a `ledger_digest_shadow_failed` notice and once per session on stderr. In `on` mode,
`ledger_digest_failed` is emitted once per failure kind. On the digest path (turn-start `on` block, compaction hook field,
the stderr warning and both notes) failure diagnostics omit ledger-derived
text. The model-visible turn-start text and the hook field are kind-only; the stderr warning and
the two notes carry `kind: detail`, where the detail is a fixed phrase, a SQLite error-code
description, or open-path detail redacted as below (never ledger row text), capped at 200
characters. The ledger watch's probe and sweep failure lines use the same fixed `kind: detail`
text (without the cap); its start-up errors (opening the operator's own database) still print
their detail. Database-open detail is redacted with registered secrets before it is capped, and other
SQLite failures report only the error code's description. A successful digest is reported as
`ledger_digest_shadow` with its counts.

The digest reads only the session's own canonical directory: a relative cwd or one that is not a
directory is refused (`invalid_cwd`), and a non-UTF-8 directory is `cwd_unresolved`. Every
user-controlled string in the rendered text passes one fingerprinted allowlist renderer: a queue
name keeps only `[A-Za-z0-9._-]` and a blocked reason only `[A-Za-z0-9 ._,:-]`; every other
character becomes `~`, and an altered or cut string ends with `~` plus 8 hex characters of
SHA-256 of the raw bytes (`a~b~3f2a9c1d`), so two different raw strings never render the same (a
raw `~` counts as altered; a cut string keeps the fingerprint after the cap-sized prefix). A
leased or running row with no expiry shows `leased_no_expiry=N`; `(caps clamped)` means a digest
cap was above its ceiling.

Rows an earlier chela stored under another spelling of this directory are invisible to scoped
reads. The model-bound text then carries only `hidden_legacy_rows: N [unknown=M]
[scan_failed=<kind>]` — never a `≥` lower-bound marker, `(scan capped)`, a cross-project count
or `--all-cwd`. The cap fact and the lower-bound (at-least) signal, with `cross_project`,
`unresolvable_rows`, typed `unknown_causes` and `failed`, live in the structured `hidden_legacy`
payload field and the stderr notice only; the payload also carries `clamped`. The legacy cwd scan
reads its rows before touching the filesystem, never fails on a non-text cwd (counted as
`unresolvable_rows`), and is memoized per process per database path read as raw bytes (so a
non-UTF-8 path is memoized too; single-flight, failures included); the memo has no invalidation,
so a legacy row written by another process after the first scan of this process is not seen
until restart. Each process prints one stderr notice.

### `ledger_watch` (`off` | `on`)

`"ledger_watch": "off" | "on"` in `config.json`, or `CHELA_LEDGER_WATCH` (the env wins; an
empty value in either place means unset). The default is `off`: no watch thread is spawned and
the session is unchanged. In a `--proactive` session that is armed (no STOP file at start),
`on` starts a `chela-ledger-watch` thread that keeps the task ledger of the session's canonical
working directory healthy without a model turn. The thread owns its own read-write connection
and read-only probe, scans the ledger's read-only digest when its next check is due, and sweeps
every queue of that cwd whose lease expired (`lease_expires_ms <= now`, raw stored queue names,
at most 64 queues per sweep, re-checked at least 5 s apart and at most 60 s apart, or as soon as
the earliest lease expiry). WakeHub activity (a mail, background or timer offer, or an
arm/disarm/pause gate change) also forces an early re-check, never sooner than the same 5 s
floor or an active backoff; a probe error is logged once per failing transition and backs off
300 s, and a sweep whose queues all fail with a non-lock error logs its failed count and the first
error's fixed `kind: detail` text once per failing transition and backs off 300 s too (a clean sweep logs the recovery). A transient
database lock (`SQLITE_BUSY`/`LOCKED`) on the writer is contention, not a fault: it is retried
after a short 1 s delay instead of the 300 s backoff. A panic in the thread is logged once per
failing transition and also backs off 300 s and waits (never a hot loop; the recovery is logged
when a tick succeeds again). While a STOP file is active, or the hub is disarmed
(`/proactive off`) or paused, the thread neither probes, sweeps nor offers a `Ledger` wake; it
rechecks every 250 ms and resumes when the gate opens (a sweep that moved rows just before the
gate closed still offers its `Ledger` wake once the gate re-opens). Each selected queue
runs in its own `BEGIN IMMEDIATE` transaction through the existing `reclaim_expired`: an
expired lease with attempts left returns to `queued`, one at `max_attempts` becomes `failed`
with reason `lease_exhausted`, and a failing queue never discards results already committed or
stops the other queues (the error is logged as a count and first error, never a raw queue
name; one unreadable queue row is skipped and counted as failed). The sweep writes with actor
`watch:<session id>`. When a sweep moved at least one row, the thread offers the existing wake
source `Ledger`, which coalesces like mail and is rendered as `ledger: expired leases were
reclaimed`; the new wave still goes through the usual STOP, goal and arming gates. The thread
is stopped and joined when the session ends (a subscriber closer wakes it immediately). Hermetic
runs force `off` and say so on stderr. A non-`--proactive` session never starts the thread.

A blocked automatic compaction above 95% occupancy ends the turn rather than
sending an oversized request. A blocked manual `/compact` prints only the
hook's own block reason — on stderr, and in the text-mode pane as
`✗ /compact blocked by PreCompact hook: <reason>` followed by a fresh prompt;
there is no separate completion line, since the hook has already said why it
did not run.

Example operator gate:

```json
{
  "hooks": {
    "PreCompact": [
      {"matcher":"manual", "command":["/usr/local/bin/precompact-gate"], "timeout_secs":5, "fail_mode":"closed"}
    ]
  }
}
```

`PostCompact` accepts the same `matcher`, `command` and `timeout_secs` config
fields as `PreCompact`, but not `fail_mode`: `PostCompact` is advisory on
every trigger, never blocking, so a config with `fail_mode` set on a
`PostCompact` entry is rejected at startup rather than silently ignored. Its
stdin carries the same `hook_event_name: "PostCompact"`, `trigger`,
`session_id`, `cwd`, `custom_instructions`, `transcript_path` and (when on)
`ledger_digest` fields as `PreCompact`, plus
`tokens_before`, `tokens_after` and `outcome` (the compaction's own outcome
label). It runs only when compaction actually freed room — not on `Declined`
or `NothingToSummarise`.

Every matching `PostCompact` hook's stdout is stripped of control, bidi-
override and zero-width characters (the same filter applied to the
`PreCompact` hook's `reason`), then concatenated into one combined text,
capped at 4096 bytes in total (not per hook) with a `\n[truncated]` suffix if
the combined text is longer; once that budget is used up, later hooks are not
run. The combined text is inserted exactly once as a tail user message for
the next model request (signalled once as `post_compact_context_added` with
its byte count) — it becomes ordinary conversation history, resent to
the model on every later request and persisted in the session store, so
treat anything a `PostCompact` hook prints as content, not a one-shot log
line; do not print secrets to its stdout. Nonzero exit, a timeout or a spawn
failure warn on stderr, notify the observer (`post_compact_hook_failed`) and
contribute nothing to the combined text — the compaction that already ran is
never undone.

On goko, these hooks are not written by hand. `soul-orchestra deploy` (W3-5,
soul-orchestra#1589) installs one shared `PreCompact` and one shared `PostCompact`
entry into `${CHELA_HOME:-~/.chela}/config.json` for chela-preferred agents. Both
entries call a single dispatcher, which finds the agent's gate at
`$PWD/.claude/hooks/precompact.sh`, so the pane's working directory must be the agent's
home.

- Before a manual `/compact`, it runs the agent's SO#1338 freshness gate and, with the
  shipped registration (no `fail_mode`), refuses the compaction when the gate blocks,
  crashes or exceeds its own 10 s limit. An auto-compaction always proceeds.
- The gate is best-effort, not a guarantee. Whenever the dispatcher itself cannot
  complete (it cannot find or trust the gate, a needed tool is missing, the gate's
  output is unusable, the working directory is not an agent home), the compaction
  proceeds and chela shows nothing, because it reads a hook's stderr only on a nonzero
  exit. If chela kills the dispatcher at its registered 15 s limit or cannot spawn it, the
  compaction also proceeds, but chela warns (`compact_hook_failed` for PreCompact,
  `post_compact_hook_failed` for PostCompact).
- After a compaction that freed room, the dispatcher's output is added to the model's
  next request as post-compact orient text (chela prints only a byte count, not the
  text), and it tries to type SO#1355's resume line. Both are best-effort: the orient
  text is absent when the dispatcher cannot complete or is killed. The resume line is
  typed only when `/pre-compact` queued the compact, and it can be dropped without
  notice (stale marker, pane mismatch, a failed or timed-out gate, a pane in copy-mode
  or gone).

The failure cases are listed in soul-orchestra `docs/precompact-hooks.md`. The
dispatcher's own warnings go to a stderr that chela does not show, so most of them leave
no record; only the gate's resume branch logs, to `precompact.log`. The `/pre-compact`
skill can type `/compact` into a chela pane the same way it does for a Claude Code pane.
