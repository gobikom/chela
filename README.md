<p align="center"><img src="assets/logo/chela.svg" width="96" alt="chela logo"></p>

# chela 🦞

**The lean, learning agent harness.**

chela replaces Claude Code / Codex CLI as the runtime for OpenClaw pool agents:
a Rust kernel with CI-enforced LOC budgets (`loc-budget.toml` and optional `loc-budget.d/` raises, total ceiling = the sum of the per-crate caps) that moves guardrails, task state, and
verify-before-done from prompt prose into kernel code. Full rationale and
architecture: [docs/DESIGN.md](docs/DESIGN.md) (R3, peer-approved 2026-07-24).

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
3. **Sign in.** Run `chela login` for a Claude subscription, `chela login codex` for a ChatGPT Codex subscription, or `chela login grok`. Or skip signing in and set the API key of your provider as an environment variable, see [Providers and model selection](docs/providers.md#providers-and-model-selection). `chela login <claude|codex|grok> --json` emits NDJSON progress events with fixed failure codes for wrappers. `chela logout <claude|codex|grok> [--json]` clears chela's stored login again; a running session keeps its in-memory token until it exits. `chela doctor` checks the setup: which providers are signed in, the model and config in use, and the next step if something is missing. It only reads, never prints a key or a token, and exits 0 when ready, 1 when not.
4. **Update.** Run the same `cargo install` command again (a prebuilt install: download the newer tarball and copy the binaries over). Apps that drive chela, such as chela-app, check `chela --version` and ask for a newer one when they need it.

**First run.** In a terminal, `chela` with no arguments opens the terminal UI when `chela-tui` is installed next to it, and the plain prompt (the same as `chela --interactive`) otherwise. `chela --model <name>` (or `--cwd`, `--sandbox`, `--policy`, each with a value) with no task starts the same chat. Run `chela doctor` first if you are not sure you are signed in.

A chat that finds a credential and is given no `--sandbox`, `--policy`, `sandbox.preset` or other sandbox grant runs its commands under `--sandbox workspace-write` by default and says so once when it starts (see [Sandbox configuration](docs/sandbox.md#sandbox-configuration)). When a credential is present and no sandbox is active, the policy refuses commands (`bash`) for the whole session; a chat says so once when it starts and names the option that turns them on (`--sandbox workspace-write`), or, when the default sandbox could not start, the reason. A script or a pipe is unaffected: `chela` with no arguments, or with only those options, there still prints the usage error and exits 10.

Need a reminder of a command or flag later? `chela help` prints a short page and `chela help <topic>` one section (`commands`, `options`, `auth`, `tools`, `exit-codes`, `login-json`, `all`).

## Security limits

The limits are stated in full where each feature is described: [sandbox](docs/sandbox.md), [approvals](docs/approvals.md), [review pass](docs/review-pass.md), [supervised children](docs/supervisor.md#irreversible-actions-in-supervised-children), [MCP servers](docs/mcp.md).

## Documentation

- [docs/providers.md](docs/providers.md): Providers and model selection, rate limits, model registry
- [docs/network.md](docs/network.md): TLS trust and network proxy
- [docs/terminal-ui.md](docs/terminal-ui.md): The terminal UI and its work panel
- [docs/interactive.md](docs/interactive.md): Commands and input in an interactive session, live progress
- [docs/approvals.md](docs/approvals.md): Approval channel on macOS, signed model switch, answering approvals
- [docs/sandbox.md](docs/sandbox.md): Sandbox configuration and Bash confinement, with their limits
- [docs/git-author.md](docs/git-author.md): Git commit author
- [docs/mcp.md](docs/mcp.md): MCP servers
- [docs/skills.md](docs/skills.md): Skills on/off and import
- [docs/hooks.md](docs/hooks.md): Hooks and the ledger digest
- [docs/sessions.md](docs/sessions.md): Session search
- [docs/headless.md](docs/headless.md): Worker result file and exit codes
- [docs/events.md](docs/events.md): Event log (JSONL)
- [docs/review-pass.md](docs/review-pass.md): Read-only review pass
- [docs/subagents.md](docs/subagents.md): What a subagent is launched with
- [docs/tasks.md](docs/tasks.md): Task ledger view and ledger watch
- [docs/orchestrate.md](docs/orchestrate.md): Orchestrator mode
- [docs/orchestrate-acceptance.md](docs/orchestrate-acceptance.md): Orchestrate: approved amendments and acceptance evidence
- [docs/supervisor.md](docs/supervisor.md): Supervisor run and limits on supervised children
- [docs/mailbox.md](docs/mailbox.md): Operator mailbox and ping-reply mailbox
- [docs/development.md](docs/development.md): Repository layout, bench and testing
- [docs/status.md](docs/status.md): Project status
- [docs/DESIGN.md](docs/DESIGN.md): Design and rationale

## License

MIT OR Apache-2.0. Private during incubation (decision 2026-07-24).
