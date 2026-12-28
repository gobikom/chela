# The approval channel on macOS

`chela --interactive --approval-channel` lets a client such as an app answer approval requests over signed frames. On macOS a plain build or download keeps refusing it. It is offered only to a chela signed with [hardened runtime](https://developer.apple.com/documentation/security/hardened-runtime) and no entitlements:

```sh
tools/sign-macos.sh ~/.cargo/bin/chela
```

The script is in this repository; without a checkout, run `codesign -f -s - -o runtime <path to chela>`. Sign again after every install or update. A client asks `chela doctor --json` and reads `approval_channel.available`.

What this protects is the session key in chela's memory. Commands confined by `--sandbox` cannot reach it. Hooks, MCP servers and verification commands run outside that sandbox, as your user, and with developer access to other processes granted on the machine such a process can read the memory of an unhardened program (denying the debugger to attach, which chela also does, does not stop it; hardened runtime does). chela also refuses the channel unless System Integrity Protection is fully enabled: any relaxation, or a state it cannot read, refuses. Not covered: replacing or re-signing the chela binary on disk, and root.

Under `--policy allow-all` commands run on your account without the sandbox unless you ask for one, so **the approval channel is not a security boundary there**: what runs unasked can change anything you can, chela's own binary included.

`--approval-commands auto` (with `--approval-channel`, default `ask`) runs command tools without asking where only chela's default would have asked. A `tool_tiers` entry, git safety, the credential-command rule, hooks and every other refusal still apply. Sub-agents of such a session still cannot run commands, as under `ask`.

**Switching the model without the channel.** A framed client (`--interactive --input-format stream-json`) can start chela with `--allow-set-model` to have signed `set_model` frames accepted without `--approval-channel`, for example under `--policy allow-all`, or on a Mac whose chela cannot offer the channel. It opens that one frame: shell lines, file reads, sharing, plan decisions, approval answers and attachments stay refused, and policy, sandbox and sub-agents are unchanged. Know what it does not protect. The frame's signature is the only check, and chela's memory, which holds the key, is not hardened as with the channel. Commands confined by `--sandbox` cannot forge a switch. Hooks, MCP servers, verification commands and unconfined commands (no `--sandbox`, or `--allow-tmux`) run as your user, and where the machine lets such a process read another's memory it can forge one, which changes spend and can send the conversation to another provider you have a credential for. Use a new key for every session. A client asks `chela doctor --json` and reads `allow_set_model`; an older chela has no such key and refuses the flag.

**Answering approval requests in the terminal UI (Linux, macOS).** When the policy asks before a command, `chela-tui` shows the request but cannot answer it by default. Start it with `chela-tui --answer-approvals` to answer there: `y` allows, `a` allows for the session, `e` edits the command, `n` or `d` denies. Everything you type then goes to chela in messages signed with a key made for that session, so text printed by the model or by a tool can never count as your answer. The limits:

- It works only on Linux and macOS. On macOS both programs must be signed with hardened runtime (`tools/sign-macos.sh <path>`, once for `chela` and once for `chela-tui`, and again after every update), and System Integrity Protection must be fully on. Elsewhere, or when `chela-tui` or chela cannot keep the key safe, one line says why and the session starts as it does without the option.
- `/model <name>`, `/stop`, `/help`, `/exit` and your skills work. `/steer` and the other commands of chela (`/status`, `/compact`, `/bg` and so on) are not available, and a line says so.
- Commands run under `--sandbox workspace-write` unless you pass `--sandbox` or `--policy` yourself or set `sandbox.preset` in `config.json`. Esc and ctrl+c stop a command that is already running, and so does quitting. Two things go on: a command whose chela was killed with SIGKILL, and, outside the sandbox, a process that the command moved to its own session (`setsid`). A stop that comes in the short moment while the sandbox is still being set up (Linux) can be missed by the command, which then starts and can run for up to 5 seconds, until the kill that follows.
- A request takes a key only after a short pause in typing (under a second), so a line you were typing when it appeared never answers it.
- `e` opens only the command, and chela gets exactly what you leave in the box. It is offered for shell commands that the box can show as they are; for any other action, allow it or deny it.
- A plan that waits for your answer is shown the same way: `y` accepts all its steps, `n` or `d` rejects it. You cannot edit a plan here.
- Esc does not close a request, because chela is waiting for the answer: press `y` or `a` to allow, `n` or `d` to deny, or ctrl+c to stop the turn.
- The option belongs to the terminal UI. With `--plain` or without a terminal it is ignored and a line says so.
- Known limit: for a moment at the start of a session, before chela protects its own process, a program that already runs under your account may be able to read the session's key. The session's own commands start later and cannot.
