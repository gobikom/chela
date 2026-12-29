# Supervisor run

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

## Irreversible actions in supervised children

In ledger-supervised sessions, `bash` and `monitor_start` check the entire command line
(the same check and one-time grant on the direct tool path and the `agent/` model bridge) for
Git or GitHub CLI names, including quote-split names and globs that could match them.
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
Hooks, verify commands and MCP servers that the operator configures run outside this check.
For an eligible request such as `git push`, the task waits for approval if the worker ends
with `done` (even with `success: false`) or text (even whitespace); an answer cut after some
text by a dropped stream or a length limit counts as a text ending because chela cannot yet
tell it from a normal one.
An answer with no content, a provider error, or a run cut short by a budget limit, turn limit,
or interrupt fails the task. Without a waiting
request, `done` with `success: false` fails for a direct model; an `agent/` task still ends `done`.
Inspect the exact command with `chela tasks show <id>`, then run `chela tasks approve <id>` or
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

### Agent launches in supervised children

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

## Git environment for supervised commands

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

## Foreign Claude workers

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
