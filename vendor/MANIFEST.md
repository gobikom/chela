# Vendor Manifest

Governance: design doc §11.1 (vendor-pin, R3 APPROVED; นุด confirmed 2026-07-24).
Pristine upstream copies live under `vendor/<upstream>-<short-sha>/` and are excluded
from the LOC gate. Files under `crates/` are chela-owned: renamed, slimmed, and logged
in PATCHES.md. `scripts/vendor-audit.sh` checks this file against the tree in both
directions and verifies every pristine copy still matches its pinned blob.

Snapshot integrity is recorded in `vendor/<upstream>-<short-sha>/BLOBS.sha` — the blob
SHA-1 of every snapshot file as it existed at the pin. The audit enforces that list
everywhere (so a hosted CI runner with no upstream clone still catches tampering) and,
when the upstream repo *is* present, re-verifies the list itself against the pin so a
forged entry is caught too. Regenerate it only when the pin changes.

`BLOBS.sha` alone would still be self-certifying, since it is committed in the same PR it
validates. `scripts/vendor-blobs-digest.sh` closes that: the expected SHA-256 of
`BLOBS.sha` is a literal in `.github/workflows/ci.yml`, so laundering an edited vendored
file requires a reviewed workflow change. **When the vendor pin changes, that literal must
be updated too** — run `scripts/vendor-blobs-digest.sh` with no arguments to print the new
value, and record the pin bump in PATCHES.md.

## Upstream pins

| Source | Repo | Pinned SHA | License | Copied files |
|---|---|---|---|---|
| claw-code | instructkr claw-code (local: ~/repos/agents/claw-code) | `6b5331576e8f2d2246205cc6587e22e3ea2fbd8e` | **MIT** (see licence note below) | 20 mapped files → `crates/`; 25 files snapshotted in `vendor/claw-code-f77886a/` |
| thclaws | thClaws/thClaws (local: ~/repos/agents/thclaws) | `2f7e253b4b71a854c581532a58fca9e16717a93e` | MIT OR Apache-2.0 | **v0: none (F1); M3: `crates/core/src/compaction.rs` (962), PARTIAL → chela-context + chela-kernel.** Later candidates: `confine.rs`, `hooks.rs` |

### F3 — the claw-code pin was re-pointed (chela#367); the snapshot is unchanged

Until 2026-12-22 this row pinned `f77886a712461a464bec546c0edf9ef46821d146`, which is not on
any public ref of instructkr/claw-code (`git fetch <sha>` → "not our ref"), so hosted CI could
only waive the upstream cross-check. Every one of the 25 blobs recorded in
`vendor/claw-code-f77886a/BLOBS.sha` is byte-identical (same git blob SHA-1) at
`6b5331576e8f2d2246205cc6587e22e3ea2fbd8e`, which is on `refs/heads/main` of
instructkr/claw-code ("fix: auto compaction threshold default 200k tokens", 2026-04-01; the
same commit message and date as the old pin, so a rebased copy), and `git fetch --depth=1
<url> <sha>` resolves it. The vendored files are untouched; only the pin changed. The
directory keeps its original `claw-code-f77886a` name so every path stays stable; the
directory suffix is a label, the pin is the row below. The claw-code waiver is gone: CI now
requires claw-code the same way as thclaws.

### F2 — the thclaws pin was re-pointed in M3, because the old one does not exist

Until 2026-08-01 this row pinned `d18302216022bb0dbf3af18a8f99d337be0b4f40` and recorded
`compaction.rs (1111)`. **That object cannot be obtained from anywhere**, so neither the SHA
nor the line count was verifiable when M3 came to use the file:

```
git -C ~/repos/agents/thclaws cat-file -t d1830221…          → could not get object info
git fetch origin d1830221…            (gobikom/thClaws)      → upload-pack: not our ref
git fetch https://github.com/thClaws/thClaws.git d1830221…   → upload-pack: not our ref
```

Re-pinned to `2f7e253b4b71a854c581532a58fca9e16717a93e`, which resolves and is fetchable: it
is `refs/heads/main` on gobikom/thClaws and is also tagged `thclaws-recovered-v0.100.0`. That
tag name is the likely explanation — thclaws was recovered after the 2026-07-27 loss of
`~/repos/agents`, and the pre-recovery history the old pin belonged to did not survive.

`compaction.rs` is **962** lines at the new pin, not 1111. The old figure is not carried
forward and is recorded here only as the number that could not be reproduced. Claiming a blob
SHA for an object nobody can fetch would be worse than saying so.

**This row is enforced by nothing.** `scripts/vendor-audit.sh` has a single hardcoded upstream
(`CLAW_SHA`, `VENDOR_DIR=vendor/claw-code-f77886a`), so no gate compares this pin to anything —
which is how it came to be unreachable without any run going red. Tracked separately; not
fixed here.

No `vendor/thclaws-<sha>/` pristine snapshot is created, for the same reason. The audit's
snapshot-presence check (`scripts/vendor-audit.sh`) only considers source paths matching
`^rust/|^rusty-`, so a thclaws path is outside it by construction; a second snapshot would
additionally need its own `BLOBS.sha`, an extension to the single-read `vendor verify` step in
`.github/workflows/ci.yml`, and a new repo variable — repo-admin work, and not M3.

### F1 — why thclaws contributes nothing to v0

thclaws' "claude-sub" provider (`providers/agent_sdk.rs`, 688 LOC) **spawns Claude Code
as a subprocess** (`claude --output-format stream-json …`). Vendoring it would make chela
depend on Claude Code and render the same-model parity benchmark circular. It is NOT
vendored, ever. Its `providers/anthropic.rs` (1377 LOC) is API-key SSE — the design §10
fallback path, not the primary one, vendored only if the claude-sub auth exit gate fires.
v0's claude-sub OAuth comes from claw-code instead (`runtime/oauth.rs` +
`AuthCredentials::BearerToken` in `api/client.rs` + the OAuth bootstrap block in
`rust/crates/rusty-claude-cli/src/main.rs`). Ratified by devlead-codex at plan review R1 against both
pinned SHAs.

### Licence note (verified at the pin, 2026-07-25)

claw-code declares `license = "MIT"` in `rust/Cargo.toml` `[workspace.package]` and ships
**no LICENSE text file anywhere in the tree** at `6b53315`
(`git ls-tree -r 6b53315 | grep -iE 'licen|notice|copying'` → empty). So:

- claw-code-derived code is **MIT only**. It is NOT dual MIT/Apache-2.0 — an earlier
  NOTICE claimed that in error; corrected in this PR.
- Because MIT requires the licence text to accompany substantial portions and upstream
  ships none, chela preserves it conservatively: `vendor/LICENSE-MIT-clawcode` holds the
  standard MIT text attributed to the claw-code upstream.
- **Upstream compliance gap** (not chela's to fix): claw-code publishes MIT-licensed code
  with no licence file. Filing an upstream issue is a นุด decision, deliberately not a
  blocker for M1.
- thclaws genuinely ships `LICENSE-MIT` + `LICENSE-APACHE`, so its row keeps
  MIT OR Apache-2.0. chela's own dual-licence posture is unchanged; MIT-only vendored
  portions are compatible with it.

## Per-file mapping — claw-code @ `6b53315`

`Treatment` is one of COPY (byte-identical), SLIM (copy minus deleted code),
MODIFIED (copy with behavioural change), PARTIAL (only a named block copied),
REWRITE (fresh code, upstream not copied), STUB (fresh minimal stand-in),
DELETE (not brought over at all).

| Source path (upstream) | Blob SHA | Dest (chela) | Treatment | Notes |
|---|---|---|---|---|
| rust/crates/runtime/src/json.rs | `d829a1584c19308c2e061c8d9f9b0eb9c2db5c9a` | crates/chela-context/src/json.rs | COPY | byte-identical |
| rust/crates/runtime/src/session.rs | `beaa435e378227996518280f5b75dee475fb746e` | crates/chela-context/src/session.rs | MODIFIED | stable rowids + plain-text `content` column (FTS5-readiness); `Session::push`/`with_messages` |
| rust/crates/runtime/src/usage.rs | `04e28dfbb656e7f8e672a55238a66295b193f3e8` | crates/chela-context/src/usage.rs | MODIFIED | test updated for the new `Session` constructor; production code since changed: Sonnet pricing (`ModelPricing::sonnet`, `fallback_tier`), see PATCHES.md 2026-10-31 |
| rust/crates/runtime/src/conversation.rs | `f7a774103e9655be02095e2cb926d79e685a2a7a` | crates/chela-kernel/src/conversation.rs | SLIM | hooks deleted; compaction re-pointed at the v0 stub; prompter arg dropped |
| rust/crates/runtime/src/prompt.rs | `6cfda445e444923988aa785ac12cffe9a354a9ac` | crates/chela-kernel/src/prompt.rs | SLIM | output-style + runtime-config sections dropped (headless) |
| rust/crates/runtime/src/config.rs | `368e7c5793c8f3ecb76975023a72cd3f373ea3d4` | crates/chela-kernel/src/config.rs | REWRITE | 1058 LOC Claude-Code settings hierarchy NOT copied; ~200 LOC chela config written fresh |
| rust/crates/runtime/src/compact.rs | `e227019c7b3f809f4cff9999fee17df5f3db247d` | crates/chela-kernel/src/compact.rs | REWRITE | Was STUB ("compaction is v1") until M3. The v1 file is written fresh against chela's own `TokenBudget` trigger and `ApiClient`; claw-code's 485-LOC summariser is still not copied. The thclaws row below covers what M3 did port |
| rust/crates/runtime/src/permissions.rs | `bed2eab03cd1d710cf0d11ef92f8d33638b7d53b` | crates/chela-kernel/src/permissions.rs | STUB | allow-all in v0 headless; policy engine is v1 (chela-policy) |
| rust/crates/runtime/src/hooks.rs | `36756a0c25476d53f1c30e344c100cc9644cc8f9` | — | DELETE | hooks are v2; call sites stripped from conversation.rs |
| rust/crates/runtime/src/lib.rs | `—` | crates/chela-kernel/src/lib.rs | PARTIAL | only `test_env_lock()` copied; the re-export block is chela-specific |
| rust/crates/runtime/src/lib.rs | `—` | crates/chela-providers/src/lib.rs | PARTIAL | same `test_env_lock()` helper; the re-export block is chela-specific |
| rust/crates/api/src/client.rs | `7ef7e832b2df0e7782ac12b451043f88d77ab7d7` | crates/chela-providers/src/client.rs | MODIFIED | `runtime::` imports re-pointed to `chela_kernel` / `crate::oauth`; chela#31 item 4 made `read_base_url` validate and reject rather than fall back to the default. "no logic change" was true when written and is not any more |
| rust/crates/api/src/sse.rs | `d7334cd5e4379b254828eec21bc7189c5eac740c` | crates/chela-providers/src/sse.rs | COPY | byte-identical |
| rust/crates/api/src/types.rs | `45d5c0824e626231e1885b6dbf6ab0fa05a9a251` | crates/chela-providers/src/types.rs | MODIFIED | chela#107: `total_tokens()` uses `saturating_add` (upstream uses raw `+`); chela#121: `CostTail` variant added to `StreamEvent` for subprocess cost propagation |
| rust/crates/api/src/error.rs | `2c3169138ef47f6ee0d243edeaeb3d9e68204a13` | crates/chela-providers/src/error.rs | MODIFIED | Recorded COPY/byte-identical until 2026-07-26 and it was neither: 134 lines upstream vs 290 here. Adds `EnvVarProblem` (M2 R2-L1 redaction), `CODE_PROVIDER_AUTH` / `CODE_CREDENTIAL_UNREADABLE` / `CODE_PROVIDER_UNREACHABLE`, and `classify_auth_failure`. Verified by `cmp` against `vendor/claw-code-f77886a/rust/crates/api/src/error.rs`; `sse.rs` passes the same check, so the method distinguishes |
| rust/crates/runtime/src/oauth.rs | `3f30a004a95825b48d572ce47d6f511e171f0083` | crates/chela-providers/src/oauth.rs | MODIFIED | credential store re-homed to `$CHELA_HOME` at 0600; Claude Code store read-only fallback |
| rust/crates/rusty-claude-cli/src/main.rs | `7cb70decb24f5642c4b6da5f57ed9e156e4fd8f5` | crates/chela-providers/src/anthropic.rs | PARTIAL | only the `default_oauth_config()` block (@:452) + callback port; the other ~3.8K LOC NOT copied |
| rust/crates/rusty-claude-cli/src/main.rs | `7cb70decb24f5642c4b6da5f57ed9e156e4fd8f5` | crates/chela-providers/src/login.rs | PARTIAL | M2: `run_login`, `open_browser`, `wait_for_oauth_callback` only. Divergences are enumerated in the module doc and logged in PATCHES.md; no count is asserted here, because a hand-maintained total goes stale the moment one is added |
| rust/crates/tools/src/lib.rs | `4071c9b9d88f28566f783dd3a22664ced0e2fbfe` | crates/chela-tools/src/lib.rs | MODIFIED | 4240 → 5-tool surface; **3** specs verbatim (`read_file`, `edit_file`, `grep_search`), `done` fresh; 15 tools + sub-agent spawner dropped. Was SLIM/"4 specs verbatim" until 2026-07-30: chela#31 item 3 gave `bash` a default timeout and an output cap upstream does not have, and its spec text and `timeout` schema now state them — a limit the caller is not told about is a trap. Logged in PATCHES.md |
| rust/crates/runtime/src/bash.rs | `a159ec64d55952051df0509982c91bef4f147097` | crates/chela-tools/src/bash.rs | MODIFIED | sandbox profile from `SandboxConfig::default()` instead of `ConfigLoader` (breaks a crate cycle); chela#31 item 3 added a default timeout, a 10 MiB capture cap that kills the child, and the `outputTruncated` field; the child runs in its own process group so the kill reaches a PID-namespace init; chela#651 P1a-int adds a session-interrupt arm (group SIGTERM → 5 s → SIGKILL → reap, `returnCodeInterpretation: interrupted`) — upstream has none of these |
| rust/crates/runtime/src/file_ops.rs | `a647b852a89581c3fc6be7b05fb827ffd7bfb58e` | crates/chela-tools/src/file_ops.rs | MODIFIED | SLIM until chela#290 (2026-08-14): `write_file` + `glob_search` RESTORED as confined rewrites (openat TOCTOU-safe create; canonicalized match confinement), not verbatim copies — upstream has neither defense. See PATCHES.md chela#290 |
| rust/crates/runtime/src/sandbox.rs | `3d834eda9bb8734b148de21b80f2132d5df2a28e` | crates/chela-tools/src/sandbox.rs | MODIFIED | container detection + profile machinery stripped; defaults to off (bench uses external bwrap). Was SLIM until 2026-07-30: chela#31 items 1 & 2 added real mount-namespace confinement (`CONFINEMENT_PRELUDE`, `pivot_root`) and re-derived `filesystem_active` from what the launcher emits. Upstream has neither |

## Per-file mapping — thclaws @ `2f7e253`

Treatment keywords and column shape are the same as the claw-code table above; the audit
parses mapping rows by treatment keyword wherever they appear, so a separate table is fine.

**Blob SHA is the object at the pin in gobikom/thClaws** — recorded so the source can be
retrieved exactly, even though no gate checks it (see F2). Treatment is **PARTIAL**, not
COPY: named blocks were ported and adapted, and the destinations are not byte-identical to
anything. The source path is written as the real thclaws path and is deliberately NOT
prefixed `rust/`, which would make the audit demand it in the claw-code snapshot.

| Source path (upstream) | Blob SHA | Dest (chela) | Treatment | Notes |
|---|---|---|---|---|
| crates/core/src/compaction.rs | `298715025139fa4c3ad3e806e114af97259a9dc2` | crates/chela-context/src/compaction.rs | PARTIAL | The pure algorithm: `compact` (drop-oldest, tool_use/tool_result pairing), `truncate_oversized_message`, `char_safe_head`, `render_for_summary`. Adapted to chela's three-variant `ContentBlock` and given a `keep_recent` floor. Divergences enumerated in PATCHES.md |
| crates/core/src/compaction.rs | `298715025139fa4c3ad3e806e114af97259a9dc2` | crates/chela-kernel/src/compact.rs | PARTIAL | The shape of `compact_with_summary` only — split, summarise, fall back on any error. Rewritten sync (chela's `ApiClient` is sync), against chela's `ApiRequest`, with a local system prompt instead of upstream's `prompts` registry. `PLAN_PRESERVE_TOOLS` / `STEP_BOUNDARY_PREFIXES` and the step-boundary compactor are NOT ported — chela has neither plan mode nor a step driver |

### Placement deviation from the approved extraction map

The plan's map sent `json.rs` and `usage.rs` to **chela-kernel** and `session.rs` to
**chela-context**. That split is not expressible in Rust: upstream `session.rs` imports
`usage::TokenUsage` while `usage.rs` imports `session::Session` (mutual recursion inside
one upstream crate), and `session.rs` also renders through `json`. Any kernel/context
split of those three files is a crate-level cycle.

Resolution (PSak ruling, 2026-07-25): all three land in **chela-context** as the base
layer; chela-kernel depends on it and re-exports `usage`/`session` so the loop's API is
unchanged. Vendored files stay byte-identical apart from the logged modifications, which
is what governance optimises for. The original map is preserved in this paragraph for
traceability.

## Written fresh (no vendor source)

| Dest | Purpose |
|---|---|
| crates/chela-context/src/render.rs | tool-output rendering + truncation — the single absorption point for v1 token discipline (plan "v0 non-foreclosure requirements" §2) |
| crates/chela-context/src/lib.rs | crate root / re-exports |
| crates/chela-transport/src/lib.rs | stream-json emitter per design §7 — M2 |
| crates/chela-transport/src/text.rs | human-readable terminal renderer — text output format with braille spinner, ANSI colors, tool call display (#226) |
| crates/chela-transport/src/scrub.rs | credential-shape scrub shared by tool-result display and provider/subprocess stderr: patterns found on the original text, overlapping spans (known values included) merged and replaced once; `scrub_one_line` = scrub then `sanitize_one_line` (chela#1012/#1014). Written fresh. No claw-code counterpart |
| crates/chela-transport/src/main_compat.rs | frozen byte-for-byte copies of the be86f77b (origin/main) display helpers (visible_one_line, is_token_separator, sanitize_line, sanitize_one_line, SeparatorForms, separator_forms, emoji_tag_len, is_bidi_or_invisible) used only by the superset-of-main display-redaction union and its differential test (chela#1353 BUX-3). Copied from chela itself, not claw-code. Written fresh. No claw-code counterpart |
| crates/chela-transport/src/plan_snapshot.rs | `plan` stream event state (chela#34): per-session revision, the latest snapshot with its task and turn, the step and title caps, the close of open steps before `turn_end`, and the replay re-emission. Written fresh. No claw-code counterpart |
| crates/chela-transport/src/scale_budget.rs | test-only shared linear-time check (`scales_linearly`, adaptive wall budget with a floor, ratio over per-size minimums): one source file, a `#[cfg(test)]` module in chela-transport and `#[path]`-included by the chela-tui and chela-context tests (chela#164). Written fresh. No claw-code counterpart |
| crates/chela-transport/src/home.rs | the one reader of `CHELA_HOME` (chela#157): absolute kept, empty means unset, relative refused; used by `default_home`, the session store path, the content store and prompt overrides. Written fresh. No claw-code counterpart |
| crates/chela-tui/src/main.rs | binary entry: arg parsing, inline viewport event loop, strip/input/status draw (epic chela#651 T1; trimmed from the chela#649 spike). No vendored source |
| crates/chela-tui/src/plain.rs | `--plain` / no-TTY exec of `chela --interactive` with the same arguments (AC-651-E). No vendored source |
| crates/chela-tui/src/tool_rows.rs | Quiet tool transcript groups and bounded expansion. Written fresh. No vendored source |
| crates/chela-tui/src/events.rs | stream-json event to transcript lines and live-strip state (from the chela#649 spike). No vendored source |
| crates/chela-tui/src/input.rs | grapheme-aware multi-line input editor (from the chela#649 spike). No vendored source |
| crates/chela-tui/src/thai.rs | render-time U+0E33 decomposition (spike F2). No vendored source |
| crates/chela-tui/src/wrap.rs | Thai-aware width wrapping (from the chela#649 spike). No vendored source |
| crates/chela-tui/src/approval.rs | pending `approval_request` state and the `approval_answer` JSON shape it would send (epic chela#651 T2, AC-649-K). No vendored source |
| crates/chela-tui/src/wire.rs | the signed channel of `--answer-approvals` (Linux, macOS): the session key, the `auth_init` line, one signed frame per user input, which typed line becomes which frame, and the arguments chela is started with (chela#471). Written fresh. No vendored source |
| crates/chela-tui/src/queue.rs | input queue as chela reports it (`process_start.input_events`): sent/strip pairing with `input_taken` / `input_received`, QUEUE-EXIT rows E1-E8 (chela#1013 PR-B). No vendored source |
| crates/chela-tui/src/thai_words.rs | Thai word-boundary dictionary segmentation for the transcript wrap (AC-651-I, spike F4); ICU (`icu_segmenter`) measured at +2.29 MiB over the plan's 1.5 MB budget, so a longest-match dictionary is used instead. No vendored source |
| crates/chela-tui/src/scrub.rs | light credential-shape scrub for text the TUI renders (auth header values, Bearer runs, token prefixes), a second layer behind the producer's scrub with no chela-transport dependency; checked against the shared corpus ci/fixtures/scrub-corpus.tsv (chela#1075). Written fresh. No claw-code counterpart |
| crates/chela-tui/src/slash.rs | the slash list: commands and the session's skills matching a draft that starts with `/`, prefix filter, selection and the list rows (chela#467). Written fresh. No vendored source |
| crates/chela-tui/src/panel.rs | the work panel (ctrl+t): the Agents tab (sub-agents of the session and the agent definitions) and the Skills tab, their rows, the selection window and the panel frame (chela#468). Written fresh. No vendored source |
| crates/chela-tui/src/ledger.rs | the work panel's Tasks and MCP tabs, read-only: runs `chela tasks list --json` and `chela mcp list --json` on a thread with a time and a size limit, and reads the rows out of the answer as untrusted text (chela#469). Written fresh. No vendored source |
| crates/chela-tui/src/signals.rs | TERM and HUP handling: ends the child chela a panel read is waiting on through the same kill and reap as a quit, and restores the terminal when the client is blocked (chela#619). Written fresh. No vendored source |
| crates/chela-tui/src/start.rs | a live start with no model chosen asks `chela models --choices --json` before raw mode and appends the model, or lists the choices and stops; short model names (chela#815). Written fresh. No vendored source |
| crates/chela-tui/src/picker.rs | the model list: rows from `chela models --choices --json`, asked off the UI thread and scrubbed, filter, selection, use or set as default, and its drawing (chela#815). Written fresh. No vendored source |
| crates/chela-tools/src/agent_defs.rs | agent definition discovery and frontmatter parsing for the agent tool (chela#750). No claw-code counterpart |
| crates/chela-tools/src/subagent.rs | blocking subagent runner for the agent tool: child chela process, watchdog, lifecycle notes (chela#750). No claw-code counterpart |
| crates/chela-tools/src/subagent_reap.rs | Single reap owner per subagent child: the one place that signals and reaps a subagent leader and its process group, shared by the wait loop, terminate, the panic guard and the exit sweeps (chela#59). Written fresh. No claw-code counterpart |
| crates/chela-tools/src/subagent_orphans.rs | Pidfd-verified sweep for the descendants a subagent leader leaves behind after it is reaped, Linux only; macOS documents the limit (chela#307). Written fresh. No claw-code counterpart |
| crates/chela-tools/src/worker_inproc.rs | in-process worker for the orchestrator ledger path (chela#43 P3-d2): InProcessWorker runs one granted child per dispatch on a std thread through SubagentContext::run_granted, maps InprocOutcome to a collected WorkerResult with stable exit_reason tokens, and cancels and joins on drop. Written fresh. No claw-code counterpart |
| crates/chela-tools/src/exec_kind.rs | per-CLI kinds for the generic exec Worker (chela#43 P4-b): Invocation, ExecPaths, ExecSpec, the ExecKind trait and ChelaPrint (chela -p flags/env and bounded WorkerResult decoding). Written fresh. No claw-code counterpart |
| crates/chela-tools/src/worker_exec.rs | generic external-CLI Worker (chela#43 P4-b): ExecWorker renders and spawns through the kernel PreparedSpawn, waits with stall/cancel on a named thread per dispatch, reports output-growth progress in heartbeat, normalizes one result and reaps on drop. Written fresh. No claw-code counterpart |
| crates/chela-tools/src/msg_send.rs | subagent child `msg_send` tool (chela#43 P2-c2b): no-recipient spec, MailboxSender with the parent-call-scoped dedupe key, model-facing error texts. Written fresh. No claw-code counterpart |
| crates/chela-tools/src/spawn_gate.rs | Pure subagent admission decision table (chela#999). Written fresh. No claw-code counterpart |
| crates/chela-tools/src/sandbox_macos.rs | macOS Seatbelt (sandbox-exec) backend: the two SBPL profiles, the launcher trust check, the fail-closed probe and the resolver (chela#1178 T4 PR-2). Written fresh. No claw-code counterpart |
| crates/chela-tools/src/sandbox_worktree.rs | Linked-worktree git-metadata read grant shared by the Seatbelt and Linux sandbox backends: resolves and verifies the canonical common git dir of the workspace's own linked worktree, or grants nothing (chela#285). Written fresh. No claw-code counterpart |
| crates/chela-policy/src/lib.rs | v1 policy engine — placeholder |
| crates/chela-policy/src/credential_cmd.rs | CredentialCommandPolicy (chela#403, L1): a shell-word lexer (quotes, substitutions, heredocs, `-c`, `eval`, wrappers) and a frozen rule table that refuses commands printing a credential, as `credential-command.<class>`. Written fresh. No claw-code counterpart |
| crates/chela-policy/src/credential_cmd_legacy.rs | Frozen copy of the CredentialCommandPolicy decision function as it was on main before chela#435; the policy's floor (what it refuses stays refused). Written fresh. No claw-code counterpart |
| crates/chela-policy/src/credential_cmd_main_floor.rs | Frozen copy of the CredentialCommandPolicy reader as it is on main at 8e9f04be (chela#435, PR #591); the policy's floor: run whole on every command the new reader allows, so what main refuses stays refused. Written fresh. No claw-code counterpart |
| crates/chela-policy/src/child_env.rs | Child-process hardening shared by bash, monitor, hooks, MCP stdio and the verify command (chela#893): startup-injection env scrub (BASH_ENV, ENV, BASH_FUNC_*, SHELLOPTS, BASHOPTS, PS4) and the empty signal mask (`clear_signal_mask`, moved from chela-tools). Written fresh. No claw-code counterpart |
| crates/chela-policy/src/windows_job.rs | Windows process-tree supervision (chela#1178 T4 PR-3): a kill-on-close job object, the suspended-child assign-then-resume and the thread walk. Written fresh. No claw-code counterpart |
| crates/chela-policy/src/group_liveness.rs | Zombie-aware process-group liveness for the raw group sweeps (chela#372): `kill(-pgid, 0)` success or EPERM settled by the member list (Linux /proc scan, macOS proc_listpgrppids + proc_pidinfo); an unreadable list keeps the group live. Written fresh. No claw-code counterpart |
| crates/chela-rpc/src/lib.rs | v1 script-RPC — placeholder |
| crates/chela/src/main.rs | CLI arg parsing — M2 |
| crates/chela/src/logs.rs | `chela logs` CLI subcommand — JSONL session query, agent filter, summary stats (#280). No claw-code counterpart |
| crates/chela/src/sessions.rs | chela sessions search and show over the existing FTS5 index (#996). Written fresh. No claw-code counterpart |
| crates/chela/tests/sessions_show_json.rs | CLI tests of chela sessions show --json over temp homes. Written fresh. No claw-code counterpart |
| crates/chela/src/terminal_ux.rs | terminal ease-of-use: the short `--help` page, `chela help <topic>` sections cut from the help text, the did-you-mean candidates read from the same text, and the usage-error report for a terminal (chela#424, chela#426). Written fresh. No claw-code counterpart |
| crates/chela/src/login_cli.rs | `chela logout` subcommand — clears chela's own stored login per provider (#50). Written fresh. No claw-code counterpart |
| crates/chela/src/start_choice.rs | which model a start uses when none is set: the decision over the sign-in rows, `chela models --choices` and the short names (chela#815). Written fresh. No claw-code counterpart |
| crates/chela/tests/start_choice_cli.rs | CLI tests of `models --choices` over a scratch home with fake sign-ins (chela#815). Written fresh. No claw-code counterpart |
| crates/chela/src/mcp_cli.rs | `chela mcp` CLI subcommand — list, add, remove and offline check (#929). Written fresh. No claw-code counterpart |
| crates/chela/src/skills_cli.rs | `chela skills` CLI subcommand — list, enable and disable a skill by name through the `disabled_skills` key of config.json (#45). Written fresh. No claw-code counterpart |
| crates/chela/src/skills_cli/draft.rs | Tool names from the newest local session that used a tool, for `chela skills create --from-last-task` (chela#45). Written fresh. No claw-code counterpart |
| crates/chela/src/skills_cli/import.rs | `chela skills import` — copy one skill directory or .md file into the project's `.claude/skills/NAME` without following symlinks, with size limits and an atomic replace (#45). Written fresh. No claw-code counterpart |
| crates/chela/src/self_test.rs | `chela --self-test` post-deploy smoke checks — /model, /status, echo task, 25 s timeout, hermetic scratch dir (#545). No claw-code counterpart |
| crates/chela-providers/src/secret.rs | `Credential` — the redacted newtype every API key and bearer token is carried in, with `expose_secret` as the one audited exit point (chela#42). No claw-code counterpart: upstream carries credentials as bare `String`, which is the defect this replaces |
| crates/chela-context/src/tool_cache.rs | per-run tool-result cache — epoch-invalidated, in-memory, returns a short stub for a repeat call rather than replaying content (M6, #103). No claw-code counterpart: upstream re-executes every tool call and has no notion of standing in for an earlier result |
| crates/chela-context/src/redactor.rs | SecretRedactor — exact-value secret matching engine with longest-first replacement, incomplete-guard for partial captures, structural JSON redaction (chela#491). No claw-code counterpart |
| crates/chela-context/src/store.rs | SQLite WAL session persistence store — sessions/messages/tasks schema with FTS5 triggers, snapshot-sync save/load, private file permissions, owner-token heartbeat. No claw-code counterpart |
| crates/chela-providers/src/agent_sdk.rs | Agent SDK subprocess provider — spawns the `claude` binary with stream-json in/out for `agent/*` models, so Claude Code subscription tokens work without a raw API key (M5, #57/#60). No claw-code counterpart: claw-code is a client of the Anthropic HTTP API, not of the Claude Code CLI protocol. chela#651 P1a-int: both spawns get their own process group, torn down on a terminal-signal interrupt by `process_group::terminate` (SIGTERM → 5 s → SIGKILL → reap); chela#827 PR-A extended this to plain `--interactive` too, so the groups are no longer session-mode-only |
| crates/chela-providers/src/paid_send.rs | Shared pre-send reservations and conservative settlements for paid HTTP inference (#1242 E1b). Written fresh. No claw-code counterpart |
| crates/chela-providers/src/openai.rs | OpenAI Chat Completions streaming client — GPT/GLM models via OpenAI-compatible API (v1.1, #196). No claw-code counterpart |
| crates/chela-providers/src/provider.rs | Provider abstraction — ProviderKind enum (Anthropic/OpenAI/GLM/ChatGptCodex), provider-aware auth resolution (v1.1, #196; ChatGptCodex added #222). No claw-code counterpart |
| crates/chela-providers/src/codex_auth.rs | ChatGPT/Codex OAuth token model — CodexAuth struct with is_expired, shared CLIENT_ID/ISSUER constants (#222). Ported from thClaws. No claw-code counterpart |
| crates/chela-providers/src/codex_auth_store.rs | ChatGPT/Codex token persistence — atomic save/load, ~/.codex/auth.json import, JWT exp extraction, token refresh (#222). Ported from thClaws. No claw-code counterpart |
| crates/chela-providers/src/login_codex.rs | ChatGPT/Codex device-code OAuth flow — 5-step flow against auth.openai.com, account_id extraction from JWT (#222). Ported from thClaws. No claw-code counterpart |
| crates/chela-providers/src/grok_auth.rs | xAI Grok subscription auth constants (issuer, Grok CLI public client id, scope), the validated Grok CLI version lookup with a floor fallback, and the grok-labelled scrubbed status error (chela#1240). Written fresh. No claw-code counterpart |
| crates/chela-providers/src/claude_login.rs | Claude Code sign-in state for `chela auth status` (chela#574): runs `claude auth status --json` with a short timeout and reads only its `loggedIn` boolean; every other field and the child's output are dropped, and a failure is a fixed reason code. Written fresh. No claw-code counterpart |
| crates/chela-providers/src/grok_usage.rs | xAI Grok subscription credit usage for `chela usage grok`, with the account id used as the billing request header and then dropped (chela#1240). Written fresh. No claw-code counterpart |
| crates/chela-providers/src/login_grok.rs | xAI Grok RFC 8628 device-code login against auth.x.ai, token-set parsing, refresh with compare-and-clear, and resolve for the grok-auth store (chela#1240). Written fresh. No claw-code counterpart |
| crates/chela-providers/src/responses_api.rs | OpenAI Responses API streaming client — chatgpt.com/backend-api/codex endpoint, flat tool schema, function_call/function_call_output history (#222). No claw-code counterpart |
| crates/chela-rpc/src/jsonrpc.rs | JSON-RPC 2.0 request/response types for MCP communication (v1.1, #186). No claw-code counterpart |
| crates/chela-rpc/src/mcp.rs | MCP client — stdio transport, tool discovery, tool call dispatch (v1.1, #186). No claw-code counterpart |
| crates/chela-rpc/src/names.rs | Tool name prefixing, validation, and reverse mapping for MCP server namespacing (v1.1, #186). No claw-code counterpart |
| crates/chela-rpc/src/registry.rs | Multi-server MCP registry — manages multiple MCP server connections, aggregates tool lists (v1.2, #207). No claw-code counterpart |
| crates/chela-rpc/src/tls.rs | shared reqwest builder: OS trust store via rustls-platform-verifier with a bundled-roots fallback, CHELA_CA_BUNDLE extra roots, and the send-error cause renderer (chela#402). Written fresh. No claw-code counterpart |
| crates/chela-kernel/src/secrets.rs | SecretLoader — config parser for ~/.config/chela/secrets.yaml, reserved key validation matching env_keys_to_scrub predicate, dotenv/raw format support, YAML subset parser (chela#491). No claw-code counterpart |
| crates/chela-kernel/src/skills.rs | Skill/slash-command discovery — walks `.claude/commands/` and `.claude/skills/` to find skill definitions, parses YAML frontmatter for descriptions (#187). No claw-code counterpart |
| crates/chela-kernel/src/skill_engine.rs | L2 skill execution engine — parses skill markdown into bash steps + instruction steps, argument substitution. Runtime drives execution with policy (#303). No claw-code counterpart |
| crates/chela-tools/src/agents.rs | Agent discovery via tmux — list sessions, resolve names, enrich with agent YAML, agent_send + agent_status (#309, #310); the reply scope `<stored mailbox root>/<agent id>` (mailbox root `<HOME>/.task-state/ping-reply`, fixed once at startup) held by a verified dir handle (ReplyScopeDir: mkdirat/unlinkat create and sweep, chela#131). No claw-code counterpart |
| crates/chela-providers/src/fallback.rs | Model fallback chain — two-level provider/model, FallbackApiClient wraps ApiClient trait (#313). No claw-code counterpart |
| crates/chela-tools/src/fallback_client.rs | Fallback client construction — build_bare_client, wrap_with_fallback, fold_fallback_groups. Moved from `chela` binary crate (#325 review follow-up). No claw-code counterpart |
| crates/chela-tools/src/http.rs | `http_fetch` — SSRF-gated minimal HTTP GET (chela#290): scheme + private-range egress policy via `Url::host()`, per-hop redirect re-validation, streaming byte-capped read, operator-only `allow_private` config. The vendored WebFetch is a different tool (prompt-answering over a page) and was not copied |
| crates/chela-context/src/paid_budget.rs | Host-wide SQLite paid-API ledger and send guard (#1242). Written fresh. No claw-code counterpart |
| crates/chela-context/src/delegation.rs | Delegation instruction parsing (chela#347) — DelegationInfo + parse_delegation for the four delegation prefixes, shared extract_prefix_field helper reused by the kernel's ping parser. No claw-code counterpart |
| crates/chela-kernel/src/builtin_skills.rs | Built-in skill fallback (chela#347) — plan/implement/review-agents/review-fix compiled via include_str! from src/skills/*.md, alias resolution (short/PRP/namespaced). No claw-code counterpart |
| crates/chela-kernel/src/callback.rs | Durable delegation callback (chela#347) — traversal/symlink-safe validate_reply_path + send_delegation_callback (reply file primary, tmux best-effort), confined to the stored ping-reply mailbox root passed in by the binary (fd walk, O_NOFOLLOW, temp file published by a no-replace rename), a reply file that was not written named in the inject and a written one injected unchanged (chela#131). No claw-code counterpart |
| crates/chela-hooks/src/lib.rs | Hook system Phase 1 (chela#390) — PreToolUse/PostToolUse hooks with bash execution, config parsing, timeout + output cap. Written fresh; upstream claw-code hooks.rs was explicitly DELETED (see mapping table above). No claw-code counterpart |
| crates/chela-context/src/worker_result.rs | WorkerResult schema + atomic file write + size caps + git state (chela#412 Phase 1). Written fresh. No claw-code counterpart |
| crates/chela-context/src/ledger.rs | Durable task ledger (chela#1388 P1): types and clock over the ledger_tasks/ledger_events tables; terminal rows are final by DB trigger; intake and reads; lease state machine; typed events. Written fresh. No claw-code counterpart |
| crates/chela-context/src/mailbox.rs | Durable mailbox (chela#1388 P2-a1a/b/c): MailState/MailRow/MailError and reads over the mail_messages table, whose state machine (born pending, one terminal move, frozen afterwards) is enforced by DB triggers installed in store.rs; send (dedupe, caps, cwd rule), cancel, the addressed-owner-guarded bump_attempt (fifth bump poisons), clean_sender and MailStore::open_writer. Written fresh. No claw-code counterpart |
| crates/chela-tools/src/attachments.rs | Prompt attachments (chela#1330) — reads up to 10 work-folder files for a framed `prompt` through `user_read`'s confined open (no symlink, fd-resolved path and identity re-checks), scans them for secrets and inlines them under one byte budget; any refusal refuses the whole prompt. Written fresh. No claw-code counterpart |
| crates/chela-tools/src/await_reply.rs | Delegation await primitive (chela#517 A1) — polls {reply_dir}/reply.md with timeout, .consumed idempotency marker; confined to the agent's reply scope under the stored ping-reply mailbox root, leaves never followed (chela#131). Written fresh. No claw-code counterpart |
| crates/chela-tools/src/bash_progress.rs | Live, redacted tail of a running bash call for the `tool_progress` stream event (chela#386): the chunk is read back from the redacted bash output document the final result is made of, behind a hold-back and two-snapshot stability, fail-closed latches, redaction and sink on a worker thread. Written fresh. No claw-code counterpart |
| crates/chela-tools/src/bash_progress/tests.rs | Unit tests and the seeded superset property test (oracle: the real final document) for `bash_progress`. Written fresh. No claw-code counterpart |
| crates/chela-context/src/git_cmd.rs | Hardened git invocation shared by every harness shell-out — hooks, fsmonitor and attribute-driven filters disabled, safe.directory pinned to the repo top-level (chela#418). Written fresh. No claw-code counterpart |
| crates/chela-orchestrate/src/lib.rs | Orchestrate crate root — module re-exports (chela#412 Phase 2). Written fresh. No claw-code counterpart |
| crates/chela-orchestrate/src/migrate.rs | Compact-then-migrate logic — MigrateConfig, should_migrate decision, progress guard, WIP commit via hardened_git (chela#412 Phase 2). Written fresh. No claw-code counterpart |
| crates/chela-orchestrate/src/continue_session.rs | Session continuation — seed_from_prior, HEAD validation, system context injection (chela#412 Phase 2). Written fresh. No claw-code counterpart |
| crates/chela-orchestrate/src/supervise.rs | Thin Rust supervise loop — spawn worker, on exit 5 spawn --continue, repeat (chela#412 Phase 2). Written fresh. No claw-code counterpart |
| crates/chela-orchestrate/src/run_log.rs | JSONL run log writer — RunEvent enum + RunLog struct for structured supervise observability (chela#412 Phase 2b). Written fresh. No claw-code counterpart |
| crates/chela-orchestrate/src/orchestrate.rs | Native task orchestration: parser, sequential/parallel loop, LLM decision subprocess, untrusted-data rendering (chela#412 Phase 3). Written fresh. No claw-code counterpart |
| crates/chela-orchestrate/src/test_support.rs | Shared unit-test helpers for the supervise/orchestrate retry tests — fake-chela argv parsing, token assertions, temp dirs; test-only via `#![cfg(test)]` so it is not production LOC (chela#1398). Written fresh. No claw-code counterpart |
| crates/chela-store/src/lib.rs | Content store kernel primitive — ContentStore struct, open/degraded, put/peek/load/delete/gc (chela#440). Written fresh. No claw-code counterpart |
| crates/chela-store/src/blob.rs | Blob I/O — TOCTOU-safe tmp→fsync→rename write, SHA-256 hash, verify-on-load (chela#440). Written fresh. No claw-code counterpart |
| crates/chela-store/src/db.rs | SQLite schema + migrations — blobs/refs tables, WAL mode, busy_timeout, 2-step GC queries (chela#440). Written fresh. No claw-code counterpart |
| crates/chela-store/src/error.rs | StoreError enum — Io, Sqlite, NotFound, TooLarge, Corrupt (chela#440). Written fresh. No claw-code counterpart |
| crates/chela-store/src/manifest.rs | Manifest + StoreRef structs, Display with blob path + CLI command (chela#440). Written fresh. No claw-code counterpart |
| crates/chela-store/src/mime.rs | MIME detection — extension map + UTF-8 check (chela#440). Written fresh. No claw-code counterpart |
| crates/chela-store/src/ref_id.rs | Random 10-hex-char ref ID generation with PK conflict retry (chela#440). Written fresh. No claw-code counterpart |

## Rules

- Copied crates are renamed `chela-*` immediately.
- Every local modification of a vendored file is logged in PATCHES.md with a date.
- Any transitive dependency discovered during extraction gets an explicit verdict
  (COPY / REWRITE / STUB / DELETE) recorded in PATCHES.md before the PR merges — no
  silent additions.
- Monthly upstream-diff review, logged in PATCHES.md even when nothing is cherry-picked.
| crates/chela-tools/src/read_files.rs | Batch file read tool (chela#594) — reads up to 10 files in 1 tool call, per-path confinement, 24K output cap, partial failure. Written fresh. No claw-code counterpart |
| crates/chela-tools/src/schema_project.rs | Schema annotation projection (chela#578) — strips title from MCP tool schemas to reduce token overhead. Written fresh. No claw-code counterpart |
| crates/chela-tools/src/web_search.rs | Multi-backend web search (chela#587) — Tavily/Brave/DDG fallback chain with 256KB cap, attribute-aware DDG parser. Written fresh. No claw-code counterpart |
| crates/chela-tools/src/x_search.rs | X search through the Grok subscription proxy, offered only when a Grok credential is stored, with citations taken from message `url_citation` annotations (chela#1240). Written fresh. No claw-code counterpart |
| crates/chela-tools/src/monitor.rs | Background process supervision tools (chela#610) — monitor_start/check/stop: bounded ring buffers, nonblocking reader threads, two-stage redaction pipeline, session-owned supervisor with autonomous reaper and process-group teardown. Written fresh. No claw-code counterpart |
| crates/chela-kernel/src/interrupt.rs | CancellationToken — turn-scoped cooperative interrupt for framed sessions, polled at loop top and between tool calls (chela#651 P1a); P1a-int adds the per-operation-class table, the process-wide session token, the running-tool slot behind `interrupt_pending`, and `cancelled_wait`. Written fresh. No claw-code counterpart |
| crates/chela-providers/src/process_group.rs | Process groups a session interrupt tears down (bash tool tree, `agent/` subprocess): shared SIGTERM → 5 s → SIGKILL → reap teardown and a registry of live groups that a second terminal signal SIGKILLs before exit (chela#651 P1a-int). Written fresh. No claw-code counterpart |
| crates/chela-kernel/src/approval.rs | Interactive-approval types for `--approval-channel` sessions: the request put to the human, the answer the kernel acts on (allow, allow for the session, edit, deny with a cause), and the `ApprovalGate` trait the runtime asks through (chela#651 P1b). Written fresh. No claw-code counterpart |
| crates/chela-kernel/src/plan.rs | Plan mode for `--approval-channel` sessions (chela#651 P1d): the `propose_plan` tool schema, step validation (1–32 steps, `[A-Za-z0-9._-]` ids, titles stripped of Cc, Cf, Default_Ignorable_Code_Point, U+2800 and U+2028–2029 from a checked-in table) and the tool result the model sees for each outcome. Written fresh. No claw-code counterpart |
| crates/chela-transport/src/session_spool/approvals.rs | Pending interactive-approval requests and the `approval_answer` frames routed to them: `action_hash` binding, first valid answer wins, stale or mismatched answers rejected (chela#651 P1b). Written fresh. No claw-code counterpart |
| crates/chela-transport/src/session_spool/plans.rs | Plan-mode registry for `--approval-channel` sessions (chela#651 P1d): the single writer of plan state — each transition records, emits its `plan_*` event and wakes the waiting gate under one lock; a proposal resolves once and the gate gets the recorded resolution; `plan_decision` dispatch, `plan_hash` binding, per-process `plan_id` nonce; a lost event or poisoned lock fails the session closed. Written fresh. No claw-code counterpart |
| crates/chela-tools/src/turn_files.rs | In-memory history and replay of workspace files written during a chat turn. Written fresh. No vendored source |
| crates/chela-tools/src/turn_files/diff.rs | Bounded unified hunks and reply formatting over redacted turn file images. Written fresh. No vendored source |
| crates/chela-tools/src/user_read.rs | The user's `read_file` (chela#651 P1c): `O_NOFOLLOW` `openat` walk under the session root, policy on the requested and the fd-resolved path, regular-file and 2 MiB checks, whole-content secret scan before emit, `(dev, ino, ctime, size)` re-check. Written fresh. No claw-code counterpart |
| crates/chela-tools/src/user_read_gate.rs | The N2 = B gate on the user's `read_file` (chela#651 P1c): admits the opened object only if Edit/Write recorded its exact `(dev, ino, ctime, size)` and the SHA-256 of what it wrote this session (from its own write fd; a failed record is a `session_note`), or it is committed byte-identical and not ignored in the repo state pinned at session creation (git binary, gitdir, work tree, `HEAD`; persisted as `read-pin`), walking the commit and trees itself and re-hashing every object; every git outcome classified under one 5 s deadline, any failure refuses as `git_unavailable` with a fixed detail and class (no byte of git's stderr is written anywhere). The Edit/Write record lands in P1c 3b. Written fresh. No claw-code counterpart |
| crates/chela-transport/src/session_spool/mod.rs | session-spool module root — submodule declarations and the shared bounds (line 64 KiB, input spool 64 MiB, work queue 64, aggregate 1/s) (chela#651 P1a). Written fresh. No claw-code counterpart |
| crates/chela-transport/src/session_spool/session.rs | authoritative events.ndjson spool + session-dir path validation (caller-supplied-path rules, sticky-bit, 0700/0600 create_new, O_NOFOLLOW attach-side checks) + InputSpoolTail and the bounded LineSplitter + AttachLock (flock single-writer, --steal SIGTERM→SIGKILL, start-time checked) (chela#651 P1a). Written fresh. No claw-code counterpart |
| crates/chela-transport/src/session_spool/input.rs | framed-input parsing + raw-fd auth_init handshake + FrameVerifier (hand-rolled HMAC-SHA256 over workspace sha2, canonical JSON, epoch fencing, per-epoch counter replay rejection, FIFO seen-id set) + SessionKey volatile wipe (chela#651 P1a). Written fresh. No claw-code counterpart |
| crates/chela-transport/src/session_spool/reader.rs | always-running input reader thread under catch_unwind (death → fail-closed exit 10) + Demux (bounded 64 WorkQueue admitted and acked at arrival, interrupt/end control) + RejectAggregator (≤1/s input_rejected/attach_rejected) (chela#651 P1a). Written fresh. No claw-code counterpart |
| crates/chela/src/session_mode.rs | framed interactive mode — --detach self-daemonising bootstrap (CLOEXEC readiness pipe, fork/setsid, fd walk), supervisor loop, attach replay-then-live; sigwait signal thread moved to `interactive_signals.rs` (chela#827 PR-A), re-exported here (chela#651 P1a). Written fresh. No claw-code counterpart |
| crates/chela/src/interactive_signals.rs | Terminal-signal machinery shared by session mode and plain `--interactive` (chela#827 PR-A): `terminal_sigset`/`prepare_process_signals`/`TerminalGuard`/`collect_signals`/`SignalThread` moved here unchanged from `session_mode.rs` (session mode's behaviour and tests stay byte-identical); plus the new plain-mode primitives `reset_terminal_signals_to_default`/`spawn_plain_signal_thread`/`plain_signal_loop` (double-SIGINT-within-2s / idle-hint / force-exit policy). Written fresh. No claw-code counterpart |
| crates/chela/src/plain_input.rs | Plain `--interactive` stdin reader thread (chela#836): the sole stdin reader (`PlainInput::{Line,Eof,Err}` over mpsc), exact-STOP/`/stop` word routed at read time to the shared `cancel_running_turn_or_hint` first-SIGINT path (never forwarded to the model, never counts toward the 2-SIGINT window). Written fresh. No claw-code counterpart |
| crates/chela/src/proactive.rs | `--proactive` REPL glue (chela#999 PR-1) — STOP-file reading (fail closed), the `chela-wake` nudge thread, the pure `next_after_wake` decision (waiting line first), `/proactive` command and idle Ctrl-C clear. Written fresh. No claw-code counterpart |
| crates/chela/src/intent_nudge.rs | Intent-line nudge for plain `--interactive` text sessions (chela#1011 UX5b): the fixed `INTENT_NUDGE` system-prompt constant, the `CHELA_INTENT_NUDGE` opt-out parser and the parse-time/assembly gates. Written fresh. No claw-code counterpart |
| crates/chela-providers/src/model_registry.rs | Read-only YAML model registry validator and resolver (agent-devops#1348 PR-3). Written fresh. No claw-code counterpart |
| crates/chela-providers/src/request_settings.rs | reasoning effort and text verbosity of a Responses request: env values, model defaults, refusal of an invalid value (chela#24). Written fresh. No claw-code counterpart |
| crates/chela-kernel/src/steering.rs | SteeringInbox (chela#839) — mutex-guarded pending-steer inbox (`open`/`close`/`offer`/`take`, `#[must_use] close`, closed-`take` preserves items for `close`), plus `render` which formats drained steers as ONE user message for injection at a turn's next step boundary. Written fresh. No claw-code counterpart |
| crates/chela-kernel/src/wake.rs | WakeHub (chela#999 PR-1) — mutex-guarded proactive wake hub: bounded timers (10..=3600 s, at most 8), BackgroundDone dedup, pending cap with a dropped count, 30 s min gap, `take` refused while a STOP is set; `render`/`source_tag`/`parse_dur` helpers. Written fresh. No claw-code counterpart |
| crates/chela-kernel/src/conversation/inbound.rs | Kernel mail delivery (chela#43 P2-b): Inbound bookkeeping (unacked entries with turn tag and group hash, re-offer set, per-turn attempt charge), drain at the injection point, the acking save with stripped applied and a clock-error retry without acks, rollback prune, reset, and the published MailStatus for the poller. Written fresh. No claw-code counterpart |
| crates/chela-kernel/src/compact_transcript.rs | Per-attempt compaction transcript snapshot for PreCompact/PostCompact hooks (chela#865, PR #986): Claude-Code-shaped JSONL of recent user/assistant text turns (tool blocks excluded, bounded), written 0600 under `$CHELA_HOME/compact-transcripts` (0700, symlink/owner checked), removed by an RAII guard on every path, stale files swept after 24h. Written fresh. No claw-code counterpart |
| crates/chela-tools/src/budget.rs | ProactiveBudget (chela#999 PR-2) — one mutex-guarded session budget: wake, spawn and fork counts, optional USD and token caps, sticky close, one `first` refusal, unknown cost closes a capped budget. Written fresh. No claw-code counterpart |
| crates/chela-policy/src/propose.rs | ProposePolicy (chela#999 PR-5) — outermost unattended policy wrapper: while `Attendance` says nobody is watching, a call the inner chain would `Ask` about is stored through a `ProposalSink` and denied as "proposed, not executed" (a store failure denies too); every other decision forwards unchanged; plus the one-shot `ApprovalPass` bound to (proposal id, tool, exact stored input) that only `check_with_approval` consumes. Written fresh. No claw-code counterpart |
| crates/chela/src/lifetime/tests.rs | Deterministic one-shot publication schedules (chela#999 PR-6a.1). Written fresh. No claw-code counterpart |
| crates/chela/src/lifetime.rs | Proactive one-shot watchdog and terminal publication (chela#999 PR-6a.1). Written fresh. No claw-code counterpart |
| crates/chela/src/outcome.rs | Single-word one-shot outcome arbitration (chela#999 PR-6a.0). Written fresh. No claw-code counterpart |
| crates/chela/src/outcome/spec_tests.rs | Exhaustive differential transition checker (chela#999 PR-6a.0 v2). Written fresh. No claw-code counterpart |
| crates/chela/src/orchestrate_cli.rs | chela orchestrate --batch/--report (chela#43 P7): batch intake, settle observer over the supervisor loop, ledger-only report. Written fresh. No claw-code counterpart |
| crates/chela/src/orchestrate_issues.rs | chela orchestrate --issues: gh-based issue fetch, untrusted-text fencing and prompt/spec builder (chela#253). Written fresh. No claw-code counterpart |
| crates/chela/src/tasks_cli.rs | `chela tasks list/show` (chela#1388 P1-b): read-only task ledger view, cwd-scoped unless `--all-cwd`, redacted output, never a lease token or event payload. Written fresh. No claw-code counterpart |
| crates/chela/src/batch_lock.rs | Advisory per-batch driver lock for `chela orchestrate --batch` (chela#256): OS flock under `<home>/orchestrate-locks/`, held for the process life, no stale lock after a crash. Written fresh. No claw-code counterpart |
| crates/chela/src/orchestrate_repl.rs | `/orchestrate` start/status/stop in the plain REPL (chela#281 PR-281a) and, from a `command` frame, in the framed loop (chela#609): a detached `chela orchestrate` child built from the typed argv, session-owned stop, `/exit` notice. Written fresh. No claw-code counterpart |
| crates/chela/src/conversation_commands.rs | What the plain chat and a framed session (chela#609) share of `/goal`, `/compact` and `/retry`: the reply texts, their short outcome codes and the prompt of a retry. Written fresh. No claw-code counterpart |
| crates/chela/src/supervisor_cli.rs | `chela supervisor run` (chela#43 P4-w): the production loop driving `Supervisor::tick` with `InProcessWorker` under the same `Ceiling` the subagent path computes; flag parsing, the generic `run_with`, the signal/grace exit (130), idle poll and ledger-error backoff. Written fresh. No claw-code counterpart |
| crates/chela/src/protected_folder.rs | `--no-commands` (chela#652): refuses a work folder that overlaps a chela or claude settings folder, or the target of a link directly in one. Written fresh. No claw-code counterpart |
| crates/chela/src/supervisor_pool.rs | `chela orchestrate --max-parallel N` (chela#282): N kernel supervisors ticked round-robin from one thread, per-slot ledger backoff, shared grace after a terminal signal. Written fresh. No claw-code counterpart |
| crates/chela/src/msg.rs | `chela msg send/list/show/cancel` (chela#43 P2-c1): operator mailbox CLI; list/show read-only and cwd-scoped unless `--all-cwd` (a hidden id reads as absent), body only in `show` and redacted, send/cancel only through the mailbox API. Written fresh. No claw-code counterpart |
| crates/chela/src/proposals.rs | `--unattended`/`--idle-min` REPL glue (chela#999 PR-5) — the idle clock reset only by human lines, the fail-closed session-store proposal sink, and `/proposals list/show/approve/reject`: approve needs the exact input shown first, claims the row open→approved by compare-and-set, runs it once through the kernel's approved-tool path, and records the redacted, clipped outcome (a failed final write is reported with the `reject` command that closes it). Written fresh. No claw-code counterpart |
| crates/chela-kernel/src/capability.rs | Capability ceiling (chela#1388 P3-a1a, I2): `Ceiling::admit` mints a sealed `Granted`, `render` produces a `PreparedSpawn`, whose `spawn_with` (P3-a1b, hardened in P3-b1a) is the guarded child spawn (the live `agent` launcher moves onto it in P3-b1b): it builds the `Command` from the rendered data and an allow-listed plain-data `SpawnRequest`, runs only an absolute approved program (exec from its checked canonical path), grants and renders roots in one canonical form, scrubs capability env, pins `HOME`/`CHELA_HOME`, keeps cwd inside the granted roots (fd-pinned and re-verified in the child before exec), re-checks each root against its canonical form at admit, and owns the parent-death guard; the closure gets only a `Spawner`, which starts at most one child. Written fresh. No claw-code counterpart |
| crates/chela-kernel/src/worker.rs | Worker trait and dispatch identifiers (chela#43 P3-c1, contract X3): `Worker` (dispatch/heartbeat/collect/cancel), `Job` (no lease token; `call_id` is the ledger key derived from the task and the non-secret `DispatchId`), `Liveness`, `Collected` (`Lost` vs `AlreadyTaken`), `WorkerError`; a dispatch consumes its non-`Clone` `Granted`, so one grant backs one dispatch and one result. Written fresh. No claw-code counterpart |
| crates/chela-kernel/src/supervisor.rs | Supervisor (chela#43 P3-c2, invariant L): leases a task of its queue, parses the spec, admits it through the `Ceiling`, starts and dispatches it with a fresh `DispatchId` and a `dispatch_started` event, then probes the worker every tick, renews the lease only when the injected `CadenceClock` says due, collects one result after exit and commits it as a pending write retried with the lease it was given; a stale lease cancels the worker and discards the result (`Collected::Lost`/`AlreadyTaken` block the task and report `Lost`). Written fresh. No claw-code counterpart |
| crates/chela-kernel/src/gate.rs | Gate trait, decision/context types, most-restrictive Composed composition, fail-closed error/panic wrapper and default policy (chela#43 P5-a, inert). Written fresh. No claw-code counterpart |
| crates/chela-kernel/src/gate_rules.rs | operator gate rule file for chela orchestrate --gate-file: strict TOML loader and a pure RuleGate that can only restrict (chela#257). Written fresh. No claw-code counterpart |
| crates/chela-kernel/src/irreversible.rs | IrreversibleGate: the one check that holds irreversible commands of a ledger-supervised child for a human, its one-time grant and the refused requests, shared by the direct tool path and the agent/ bridge (chela#651). Written fresh. No claw-code counterpart |
