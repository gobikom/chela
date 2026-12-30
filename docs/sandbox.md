# Sandbox

## Sandbox configuration

**What counts as a credential.** These affect command policy and the plain-chat default:

- a sign-in file that chela reads: `credentials.json`, `codex-auth/default.json` or `grok-auth/default.json` under `$CHELA_HOME` (default `~/.chela`);
- Claude Code's `.credentials.json` or `credentials.json` under `~/.claude` (or `$CLAUDE_CONFIG_HOME`);
- Codex CLI's `~/.codex/auth.json`;
- a non-empty `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN`.

With none of these, command policy defaults to `allow-all`: commands run unasked and unconfined only when neither approval tiers nor a sandbox apply. With credentials, `-p` refuses commands unless confinement is active or you pass `--policy allow-all`.

A terminal chat that has none of them, and would otherwise have got the default sandbox, says so in one line when it starts (chela#545): on stderr as `chela: this chat has no sandbox: …` in text mode, and as a non-fatal `error` event with the code `commands_unconfined`. The line names `--sandbox workspace-write`, or, where no sandbox can start, says that the option would refuse commands. It is not said when you chose a sandbox, policy, GitHub token file or tmux socket, when commands are not offered or need approval, when `CHELA_REQUIRE_CONFINEMENT` refuses them (macOS, Windows), or for `-p`, `orchestrate` and the supervisor. With `--sandbox workspace-write`, chela also refuses commands when the start folder holds a `gh` credential store (for example HOME after `gh auth login`).

Set `sandbox.preset` in `config.json`, for example `{"sandbox":{"preset":"workspace-write"}}`.
The `--sandbox` flag overrides this setting. The available presets are `read-only`,
`workspace-write`, and `danger-full-access`. Without a preset or an explicit choice below,
`workspace-write` is the default for a plain terminal chat that finds a credential and for a
framed chat with `--approval-channel` and `CHELA_TERMINAL_CHAT=1`, even without credentials.
The default applies only if the chat has no `--sandbox`, no `--policy`, no gh token file (`sandbox.gh_token_file` or
`--gh-token-file`) and no tmux socket (`sandbox.tmux` or `--allow-tmux`: a granted socket runs
commands on the host, outside any sandbox). It says so
in one start-up line (`this chat runs sandboxed (workspace-write): …`), and `process_start`
carries `"sandbox":"workspace-write","sandbox_default":true`. Commands may then write only inside
the work folder (operator verify commands excepted, see below), and on macOS they have no network and cannot read the home directory outside
the work folder. **On Linux, commands under the presets (the default included) keep network access.** To opt out, start with `--policy allow-all` for unconfined commands (`--sandbox danger-full-access` disables only the preset).
A plain chat drops a failed or downgraded default and says why. With `--approval-channel`,
if a restricting preset cannot start, command tools and signed shell lines stay off for the session.
Only runs without the channel can retry a failed probe (at least 30 seconds later).
If the sandbox starts but cannot protect credential or secret files, commands without credentials
still run inside it and can read those files; with credentials commands stay off.
`/orchestrate` uses the chat default for in-process batches without a recorded level unless the line sets `--sandbox` or `--no-commands`.
Commands in a batch using this default run inside the sandbox without asking, even when credentials are present.
Sub-agents get the same preset. `-p`, unmarked stream-json, framed sessions without the channel,
`--proactive --unattended`, standalone orchestrate and the supervisor never get the chat default.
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

## Session approval display

A session approval action that cannot be displayed verbatim is refused, including when
whole-text redaction detects a split registered value or vendor-prefix token, or a run beside
a recognized marker with at least eight token characters and at least one hidden form before
the end of the run farther from the marker.
A withheld reason shows one marker in the display copy. This display check does not change
confinement or the standalone `chela tasks` approval check. Whole-text withholding is off when
`CHELA_SUBAGENT` is set.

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
instead (parsed as above). On macOS a subagent watches its parent (kqueue `NOTE_EXIT`)
and attempts a bounded sweep of its tracked groups when the parent dies. It reports
sweep failures if the watchdog has not already ended the process. It can miss
an in-flight spawn that does not register in time, an unfinished sweep, or a command
that has left its tracked group. Linux uses `PR_SET_PDEATHSIG` with
SIGKILL instead: an abrupt parent death can kill the subagent before it cleans up its
separate command groups. On either OS, SIGKILL sent directly to a subagent can leave
those groups running. `chela --interactive --approval-channel` is
offered only to a chela signed with hardened runtime, see [The approval channel on
macOS](approvals.md#the-approval-channel-on-macos).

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
