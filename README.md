<p align="center"><img src="assets/logo/chela.svg" width="96" alt="chela logo"></p>

# chela 🦞

**The lean, learning agent harness.**

chela is a command-line agent harness written in Rust. It runs a language-model agent in your terminal: the agent reads and edits files and runs commands, under a policy and, where you have one on, an OS sandbox. It is an alternative to tools such as Claude Code and Codex CLI.

Guardrails, task state and verify-before-done live in the code, not in prompt text. CI caps the size of each crate. Design and rationale: [docs/DESIGN.md](docs/DESIGN.md).

## Install

### Prebuilt binaries (macOS, Linux)

Download a release from the [releases page](https://github.com/gobikom/chela/releases). On another platform, [build from source](#build-from-source).

A release carries one tarball per platform, `SHA256SUMS`, and a Sigstore bundle (`.sigstore.json`) next to every file. A tarball holds `chela`, `chela-tui`, the licenses and `NOTICE`.

| Platform | Tarball |
| --- | --- |
| macOS, Apple silicon | `chela-<version>-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `chela-<version>-x86_64-apple-darwin.tar.gz` |
| Linux, x86_64 | `chela-<version>-x86_64-unknown-linux-gnu.tar.gz` |
| Linux, arm64 | `chela-<version>-aarch64-unknown-linux-gnu.tar.gz` |

1. **Download** the tarball for your platform and `SHA256SUMS` into one directory.
2. **Check the checksum:** `shasum -a 256 -c --ignore-missing SHA256SUMS`.
3. **Optionally verify the build provenance** (needs the [GitHub CLI](https://cli.github.com)):

   ```sh
   gh attestation verify <tarball> -R gobikom/chela --signer-workflow gobikom/chela/.github/workflows/release.yml --source-ref refs/tags/v<version> --source-digest <tag-commit-sha> --deny-self-hosted-runners
   ```

   It proves the tarball was built by this repository's `release.yml` workflow, on a GitHub-hosted runner, from that tag and that exact commit.

   `<tag-commit-sha>` is the 40-hex commit the tag points at, for example from `git rev-parse v<version>^{commit}`. Without `--signer-workflow`, `--source-ref` and `--source-digest` it only proves that some attested workflow of this repository built it.
4. **Install:** `tar -xzf <tarball>`, then copy `chela` and `chela-tui` from the extracted folder to a directory on your `PATH`, for example `~/.local/bin`. With both in the same directory, typing `chela` alone in a terminal opens the terminal UI. For the command line only, copy `chela` alone. Check with `chela --version`; it prints `chela <version>+<commit>`.

The Linux binaries are built against glibc 2.35 (Ubuntu 22.04), so they need glibc 2.35 or newer. The macOS binaries are not signed or notarized.

A file downloaded in a browser carries the quarantine flag, and Gatekeeper then refuses to run it. Clear the flag on that one file with `xattr -d com.apple.quarantine chela` (a download with `curl` or `gh release download` does not get the flag). Do not turn Gatekeeper off. Apps that bundle chela, such as chela-app, sign the bundled binary with their own identity.

### Build from source

1. Install Rust through [rustup](https://rustup.rs). The workspace declares no minimum Rust version; CI builds with the pin in `ci/rust-toolchain.version` (currently 1.98.1), so a current stable toolchain is the safe choice. You also need a C compiler for the bundled SQLite (Xcode command line tools on macOS, `build-essential` or `gcc` on Linux).
2. Install both binaries, naming the packages:

   ```sh
   cargo install --git https://github.com/gobikom/chela --locked chela chela-tui
   ```

   They go to `~/.cargo/bin`; put it on your `PATH` and check with `chela --version`. For the command line only, name only `chela`.

To update, run the same command again, or download the newer tarball and copy the binaries over. Apps that drive chela, such as chela-app, check `chela --version` and ask for a newer one when they need it.

## First run

With no model set and the terminal UI installed, `chela` on a terminal starts on your one subscription sign-in and says so, or lists the commands to choose from; `chela sol` or `chela opus` picks one by short name. See [Start](docs/terminal-ui.md#start). A run that is not on a terminal uses the built-in model, `gpt-5.5`, which needs `OPENAI_API_KEY`; set `--model` there to use another. See [Signing in](docs/providers.md#signing-in).

```sh
chela doctor             # what is signed in, which model, what to do next
chela --sandbox workspace-write               # start a chat, commands confined
chela -p "<task>" --sandbox workspace-write   # run one task and exit, commands confined
chela help               # short help; chela help <topic> for one section
```

A terminal chat does not need the flag when chela finds a sign-in or an Anthropic key: the sandbox is then on by default.

**Which keys turn the default sandbox on.** Only these: a sign-in file from `chela login`, Claude Code or Codex CLI, or `ANTHROPIC_API_KEY` / `ANTHROPIC_AUTH_TOKEN`. With only another provider's key, such as `OPENAI_API_KEY` for the default model, chela runs as `--policy allow-all`: **commands run unasked and unconfined.** A terminal chat says so in one line when it starts. To confine them, start with `--sandbox workspace-write`.

In a terminal, `chela` opens the terminal UI when `chela-tui` is installed next to it, and a plain prompt otherwise. The default sandbox is also left off when you set a sandbox, policy, GitHub token file or tmux socket yourself, or when it cannot start. Details: [Starting a chat](docs/interactive.md#starting-a-chat).

## Security limits

Read these before you give chela access to anything you care about. The linked page states each limit in full.

- **Sandbox** ([sandbox](docs/sandbox.md)):
  - With only a key such as `OPENAI_API_KEY` and no sandbox or policy set, commands run unasked and unconfined. A terminal chat says so when it starts.
  - The default sandbox is for terminal chats only, not `-p`, `orchestrate` or the supervisor.
  - With a sign-in or Anthropic key, `-p` refuses commands unless you pass `--sandbox workspace-write` or `read-only`, which confine them, or `--policy allow-all`, which runs them unconfined. With only another provider's key it runs them unconfined.
  - On Linux, commands under the sandbox presets keep network access.
  - Operator verify commands run outside the sandbox.
  - On Windows nothing confines commands.
  - With `--policy allow-all` commands are unconfined unless you ask for a sandbox.
  - A preset is `--sandbox` or `sandbox.preset` set to `read-only` or `workspace-write`. Commands are confined only under a preset or a terminal chat's default sandbox, and there a command that cannot be confined is refused. Where neither applies, the headless policy (the default with a sign-in or Anthropic key) refuses commands, and `--policy allow-all` (the default otherwise) runs them unconfined.
  - In a linked git worktree, confined commands can read the repository's whole common git dir.
  - The agent can read a GitHub token you grant it.
  - The refusal of pushes to `main`/`master` reads command text and can be missed. Protect branches on the server.
- **tmux** ([tmux access](docs/sandbox.md#tmux-access-in-confined-bash-opt-in-high-risk)): a tmux socket you grant with `--allow-tmux` or `sandbox.tmux` is a full escape hatch. Commands run on the host, outside the sandbox.
- **Approvals** ([approvals](docs/approvals.md)): hooks, MCP servers and verification commands run outside the sandbox, as your user. Under `--policy allow-all` the approval channel is not a security boundary.
- **Session redaction** ([events](docs/events.md)): whole-text withholding for credentials split by hidden characters is limited to final message and tool result events, paired error text, and session approval display text. It does not replace ordinary redaction elsewhere.
- **MCP servers** ([MCP](docs/mcp.md)): chela's child processes get a chela-configured server only if it is marked `allow_in_children`; your own session starts every server it selects. chela does not limit the servers an `exec-claude` worker loads from Claude's own settings. Images returned by MCP tools are not redacted.
- **Supervised children** ([supervisor](docs/supervisor.md#irreversible-actions-in-supervised-children)): the gate on irreversible actions covers only supervised children's commands: not ordinary sessions, non-command tools or foreign workers. The `exec-claude` worker and named foreign Claude workers run unconfined with every tool allowed. The gate checks command text, is not a shell sandbox, and has more gaps than these: read the linked list.
- **Orchestrator** ([orchestrate](docs/orchestrate.md)): `--no-commands` does not stop your hooks or `allow_in_children` MCP servers, or `--mail-to`. A job can still write files that you or your tools later run, and send data over the network.
- **Hooks** ([hooks](docs/hooks.md)): what a `PostCompact` hook prints becomes part of the conversation, is sent to the model and is saved. Do not print secrets.

The [review pass](docs/review-pass.md) page describes how to run a read-only review, and what its prompt still reads.

## Documentation

- [docs/providers.md](docs/providers.md): Signing in, providers and model selection, rate limits, model registry
- [docs/network.md](docs/network.md): TLS trust and network proxy
- [docs/terminal-ui.md](docs/terminal-ui.md): The terminal UI and its work panel
- [docs/interactive.md](docs/interactive.md): Starting a chat, commands and input, live progress
- [docs/approvals.md](docs/approvals.md): Approval channel on macOS, signed model switch, answering approvals
- [docs/sandbox.md](docs/sandbox.md): Sandbox configuration and Bash confinement, with their limits
- [docs/git-author.md](docs/git-author.md): Git commit author
- [docs/mcp.md](docs/mcp.md): MCP servers
- [docs/skills.md](docs/skills.md): Skills on/off and import
- [docs/hooks.md](docs/hooks.md): Hooks, the ledger digest and what survives a compaction
- [docs/sessions.md](docs/sessions.md): Session search
- [docs/subagents.md](docs/subagents.md): What a subagent is launched with
- [docs/tasks.md](docs/tasks.md): Task ledger view and ledger watch
- [docs/orchestrate.md](docs/orchestrate.md): Orchestrator mode
- [docs/orchestrate-acceptance.md](docs/orchestrate-acceptance.md): Orchestrator: approved amendments and acceptance evidence
- [docs/supervisor.md](docs/supervisor.md): Supervisor run and limits on supervised children
- [docs/mailbox.md](docs/mailbox.md): Operator mailbox and ping-reply mailbox
- [docs/headless.md](docs/headless.md): Worker result file and exit codes
- [docs/events.md](docs/events.md): Event log (JSONL)
- [docs/review-pass.md](docs/review-pass.md): Read-only review pass
- [docs/development.md](docs/development.md): Repository layout, benchmark, testing
- [docs/DESIGN.md](docs/DESIGN.md): Architecture and rationale

## License

MIT OR Apache-2.0 ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)). Notices for included third-party code are in [NOTICE](NOTICE).
