# PATCHES.md — vendored-code modification log

Format: `YYYY-MM-DD | file | change | why`
Monthly upstream-diff reviews are logged here even when nothing is cherry-picked.
**New rows go in `patches.d/<NNN>-<slug>.md`** (chela#419, refs #43), one file per row holding exactly one line in the format above, so two open PRs never edit the same line. Every reader (`scripts/vendor-audit.sh`) treats this file plus all fragments, in sorted order, as one log; the history below stays here. The file cell is comma-separated repo-relative paths that exist (no spaces, leading `/` or `..`); a deleted file is written `removed:<path>` (absent now, and present in git history when the checkout has it). Dates must be real calendar dates, no later than today in UTC plus one day. A fragment is at most 4096 bytes, its number at most 6 digits, and `patches.d/` holds at most 1000 fragments. A support-module verdict counts only as an exact cell: here, the module alone in the first cell of a verdict table and exactly one verdict (optionally bold) in its Verdict cell; in a fragment, the module as a file-cell token and the whole change cell exactly one of `REWRITE`, `DELETE`, `STUB`, `COPY`, `RE-POINTED`. Do not append new rows to this file.
Per-file provenance (source path, blob SHA, treatment) lives in `vendor/MANIFEST.md`.

---

## M1 — vendor extraction from claw-code @ `f77886a` (2026-07-25)

### Support/stub dependency verdicts

Every crate-internal import of the mapped files, with its verdict. The four verdicts are
COPY / REWRITE / STUB / DELETE; nothing is added silently.

| Module (upstream) | LOC | Needed by | Verdict | Where it landed |
|---|---|---|---|---|
| runtime/config.rs | 1058 | conversation, oauth, bash, prompt | **REWRITE** | crates/chela-kernel/src/config.rs (~200 LOC fresh) |
| runtime/hooks.rs | 349 | conversation | **DELETE** | — (call sites stripped) |
| runtime/compact.rs | 485 | conversation | **STUB** | crates/chela-kernel/src/compact.rs |
| runtime/permissions.rs | 232 | conversation, tools | **STUB** | crates/chela-kernel/src/permissions.rs |
| runtime/usage.rs | 309 | conversation, session | **COPY** | crates/chela-context/src/usage.rs (placement deviation, below) |
| runtime/session.rs | 432 | conversation, usage, compact | **COPY** | crates/chela-context/src/session.rs |
| runtime/json.rs | 358 | session | **COPY** | crates/chela-context/src/json.rs (placement deviation, below) |
| runtime/sandbox.rs | 364 | bash | **COPY (slimmed)** | crates/chela-tools/src/sandbox.rs |
| api/{error,sse,types}.rs | 565 | client | **COPY** | crates/chela-providers/src/{error,sse,types}.rs |
| runtime/lib.rs (`test_env_lock`) | 6 | prompt tests, oauth tests | **COPY (partial)** | chela-kernel + chela-providers crate roots |
| tools crate `api`/`runtime` path deps | — | tools/src/lib.rs | **RE-POINTED** | → chela-providers / chela-kernel / chela-context |

Discovered during extraction, not in the plan's table, verdict assigned here:

| Module (upstream) | Needed by | Verdict | Rationale |
|---|---|---|---|
| runtime/lib.rs `test_env_lock()` | prompt.rs + oauth.rs test modules | **COPY (partial)** | 6-LOC test helper; the alternative is duplicating an env mutex per file, which is what caused the cross-file test races fixed below |
| api/src/lib.rs | crate root only | **DELETE** | replaced by chela-providers' own re-export block |
| runtime/{mcp,mcp_client,mcp_stdio,remote,bootstrap}.rs | not reachable from mapped files | **DELETE** | MCP + remote-proxy are out of v0 scope entirely (design §12); confirmed unreferenced after the slim |

### Per-file modifications

| Date | File | Change | Why |
|---|---|---|---|
| 2026-07-25 | crates/chela-context/src/session.rs | Added `ConversationMessage.id` (stable rowid) + `Session.next_id`; new `Session::push` / `Session::with_messages`; persist `id` and a derived plain-text `content` column; `ContentBlock::plain_text` / `ConversationMessage::plain_text`; added `system_text` constructor | Plan "v0 non-foreclosure requirements" §3 — session store must be FTS5-ready (plain-text content column, stable rowids) so a SQLite/FTS5 backing store can be added in v1/v2 without a migration. Ids are allocated only by `push`, never reused, and survive save/load |
| 2026-07-25 | crates/chela-context/src/usage.rs | Test updated to build sessions via `Session::with_messages` | Struct-literal construction no longer compiles now that `Session` carries an id allocator. No production-code change |
| 2026-07-25 | crates/chela-kernel/src/conversation.rs | Deleted `HookRunner` field, `new_with_features`, `run_pre_tool_use`/`run_post_tool_use` calls, `format_hook_message`, `merge_hook_feedback`; dropped the `PermissionPrompter` argument from `run_turn`; replaced `AutoCompactionEvent`/`maybe_auto_compact` with a `context_exhausted` flag from the compaction stub; `session.messages.push(..)` → `session.push(..)` | Hooks are v2 (DELETE verdict). No human is present in headless v0, so an interactive prompter is dead weight. v0 must not silently rewrite the session, so exhaustion is reported instead of compacted. `push` is required for stable ids |
| 2026-07-25 | crates/chela-kernel/src/prompt.rs | Deleted `with_output_style` + the `# Output Style` section, `with_runtime_config` + `render_config_section`, and the `ConfigError` variant of `PromptBuildError`; dropped the hooks and auto-compaction bullets from the `# System` section | Output styles are a REPL feature (no REPL in v0). The config section existed to dump the Claude-Code settings tree, which chela does not have. Advertising hooks/compaction the harness does not implement misleads the model |
| 2026-07-25 | crates/chela-kernel/src/lib.rs, crates/chela-providers/src/lib.rs | Copied `test_env_lock()` (6 LOC) from upstream `runtime/src/lib.rs` into both crate roots; the rest of each root is chela-specific module declarations and re-exports | Upstream's `runtime` was one crate with one env mutex; splitting it across chela-kernel and chela-providers means each crate needs its own copy of the helper for its own test binary. Both are poison-tolerant, matching upstream — a helper that panics on poison turns one test failure into a cascade |
| 2026-07-25 | crates/chela-providers/src/anthropic.rs | New file holding only the `default_oauth_config()` block from upstream `rusty-claude-cli/src/main.rs:452` plus `DEFAULT_OAUTH_CALLBACK_PORT`, renamed to `anthropic_oauth_config()` and split into named constants | The Anthropic endpoints and public OAuth client id are the F1 bootstrap values v0 needs; the surrounding 3.9K-LOC CLI (REPL, renderer, command dispatch, login flow) is not vendored. The login *flow* that consumes these constants is M2 work |
| 2026-07-25 | crates/chela-providers/src/client.rs | `use runtime::{…}` → `use chela_kernel::OAuthConfig` + `use crate::oauth::{…}`; `runtime::OAuthTokenSet` → `crate::oauth::OAuthTokenSet` (6 sites); `runtime::load_oauth_credentials` → `crate::oauth::…` (3 sites); test `env_lock()` now delegates to the crate-wide `test_env_lock()` | Crate rename. The env-lock change is a bug fix, not cosmetics: `client.rs` had its own `OnceLock<Mutex>` while `oauth.rs` used the crate one, so two independent mutexes guarded the *same* process-global credential env vars and the test modules could interleave. It also used `.expect("env lock")`, which turned one failure into a cascade of poison panics |
| 2026-07-25 | crates/chela-providers/src/oauth.rs | `use crate::config::OAuthConfig` → `chela_kernel::{default_home, OAuthConfig}`; `credentials_home_dir()` now returns `$CHELA_HOME` (default `~/.chela`) instead of `$CLAUDE_CONFIG_HOME`/`~/.claude`; `load_oauth_credentials` falls back to Claude Code's store **read-only** via new `claude_code_credentials_path()` + `read_oauth_credentials_at()`; `write_credentials_root` chmods 0600 via new `restrict_to_owner()` before the atomic rename; tests set `CHELA_HOME` and neutralise the fallback path | chela never writes into Claude Code's credential store — one store per `$CHELA_HOME` gives the pool per-agent isolation with no shared global default (design §"Security & credential handling"). v0 scope explicitly allows reusing an existing valid Claude Code credential, so the read-only fallback stays. Upstream left credential files at the process umask; 0600 is required by the plan. Tests neutralise the fallback so they can never pick up a real developer credential and pass for the wrong reason. **Correction (R1/F4):** this entry originally claimed the chmod-before-rename meant the token was "never world-readable, not even for an instant". That was wrong — `fs::write` created the temp file at `0666 & ~umask` first. Superseded by the R1 fix below, which creates the temp file 0600 |
| 2026-07-25 | crates/chela-tools/src/lib.rs | Slimmed 4240 → ~460 LOC. Kept: the `bash`/`read_file`/`edit_file`/`grep_search` specs **verbatim** (descriptions + JSON schemas untouched), the dispatch/`from_value`/error helpers, `AnthropicRuntimeClient` and its `ApiClient` impl, `convert_messages`, `push_output_block`, `response_to_events`, `tool_specs_for_allowed_tools`. Added: the `done` tool (fresh) and `ChelaToolExecutor`. Deleted: `write_file`, `glob_search`, `WebFetch`, `WebSearch`, `TodoWrite`, `Skill`, `Agent`, `ToolSearch`, `NotebookEdit`, `Sleep`, `SendUserMessage`, `Config`, `StructuredOutput`, `REPL`, `PowerShell`, the whole sub-agent spawner (`AgentJob`, manifest/terminal-state persistence), `ToolRegistry`, and the tool-search scorer. `to_pretty_json` replaced by `chela_context::render_tool_output`. `max_tokens` now comes from `LoopConfig` instead of a hardcoded 32_000 | v0 ships five tools; everything else is v1+ or out of scope (design §12). Specs are copied verbatim per the plan's risk mitigation — edit ergonomics are the hard 20%, so they are tuned on bench evidence, not guesses. Rendering moved to chela-context per "v0 non-foreclosure requirements" §2: all tool-output truncation/rendering must live in one crate so v1 rtk-logic has a single absorption point |
| 2026-07-25 | crates/chela-tools/src/bash.rs | `sandbox_status_for_input` sources `SandboxConfig::default()` instead of `ConfigLoader::default_for(cwd).load()`; dropped the `crate::ConfigLoader` import | `ConfigLoader` lives in chela-kernel, and chela-kernel already depends on nothing in chela-tools — reading it from `bash.rs` would make the two crates circular. v0 has no per-project sandbox profile to read (defaults are off; bench isolation is external bwrap), so the loader bought nothing. Per-request overrides in `BashCommandInput` still work |
| 2026-07-25 | crates/chela-tools/src/file_ops.rs | Deleted `write_file`, `glob_search`, `WriteFileOutput`, `GlobSearchOutput`, `normalize_path_allow_missing`, and the now-unused `Reverse`/`Instant` imports; rewrote the test module against the three surviving primitives and added coverage for edit-miss and no-op-edit rejection | Neither `write_file` nor `glob_search` is a v0 tool. The old tests used `write_file` as a fixture helper, so they were rewritten to seed files directly rather than keeping dead production code alive for tests |
| 2026-07-25 | crates/chela-tools/src/sandbox.rs | Deleted `ContainerEnvironment`, `SandboxDetectionInputs`, `detect_container_environment*`, `resolve_sandbox_status`, and the `in_container`/`container_markers` fields of `SandboxStatus`; `SandboxConfig` defaults `enabled` and `namespace_restrictions` to **false** (were true); renamed `CLAWD_SANDBOX_*` env vars to `CHELA_SANDBOX_*` | Plan verdict is "COPY (slimmed) — subprocess exec path only; profile machinery stripped to v1". Benchmark isolation is an external bwrap wrapper (Phase 0, PR#7/#13); a second nested isolation layer inside chela produces confusing failures and skews wall-clock. Env-var rename avoids colliding with a real claw-code install on the same machine |

### chela#382 L1 session persistence foundation (2026-08-26)

| Date | File | Change | Why |
|---|---|---|---|
| 2026-08-26 | crates/chela-context/src/store.rs | Added fresh SQLite WAL SessionStore with sessions/messages/tasks schema, FTS5 sync triggers, snapshot-sync save_turn, resume_latest, search, private directory/file permissions, and owner-token heartbeat thread | Layer 1 of continuous conversation (#382): persist interactive conversation state to disk without changing task-boundary semantics yet |
| 2026-08-26 | crates/chela-kernel/src/conversation.rs | Added optional SessionStore owned by ConversationRuntime and non-fatal save_turn after successful turns | Interactive persistence should degrade with warnings, not abort turns |
| 2026-08-26 | crates/chela/src/main.rs | Added --resume/--sessions CLI plumbing and SessionStore construction for interactive mode only; one-shot remains stateless | Enables crash/restart recovery and session listing while preserving one-shot behaviour |

## R1 review fixes — PR #20 round 1 (2026-07-25)

Eight findings from the multi-agent review (3 high / 3 medium / 2 low, 0 critical).
Artifact: `.prp-output/reviews/pr-20-agents-review.md`. Entries below cover changes to
vendored files; the rest of the fixes are in chela-owned code and CI.

| Date | File | Change | Why |
|---|---|---|---|
| 2026-07-25 | crates/chela-providers/src/oauth.rs | **F3** — `load_oauth_credentials` no longer wraps the Claude Code fallback in `.unwrap_or(None)`: `NotFound` maps to `Ok(None)`, every other `ErrorKind` propagates with the store path in the message. **F4** — `write_credentials_root` now creates its temp file via `OpenOptions::create_new().mode(0o600)` (new `create_private` + `temp_credentials_path` helpers, temp name includes the pid) instead of `fs::write` + chmod, and removes the temp file on any failure. **F7** — `credentials_home_dir` maps the new `default_home` error to `io::ErrorKind::NotFound`. **F8** — hand-written redacting `Debug` for `OAuthTokenSet`, `StoredOAuthCredentials`, `PkceCodePair`, `OAuthTokenExchangeRequest`, `OAuthRefreshRequest`, `OAuthCallbackParams` | F3: a corrupt or permission-denied foreign store was indistinguishable from "never logged in", so chela silently forced a fresh login instead of reporting the real fault. F4: `fs::write` creates at `0666 & ~umask` (0664 measured), so the token was group/world-readable between create and chmod — the previous comment claimed otherwise and was wrong. F7: restores upstream's fail-closed behaviour. F8: these types derived `Debug` and printed secrets in cleartext under `{:?}`; AC4 forbids plaintext tokens in output or logs, and M2 adds the CLI and stream-json sinks that would have exercised it |
| 2026-07-25 | crates/chela-providers/src/client.rs | **F8** — hand-written redacting `Debug` for `AuthSource` and the client-side `OAuthTokenSet`. `AnthropicClient` keeps its derive and inherits redaction by delegation | Same class as above. Upstream's own `masked_authorization_header()` shows the intended posture; the derive defeated it |
| 2026-07-25 | crates/chela-tools/src/bash.rs | **F5** — new `harden_env!` applied to every spawned child in both `prepare_command` and `prepare_tokio_command`, including the sandbox-launcher branch: scrubs `CLAUDE_CONFIG_HOME`, `CLAUDE_CODE_OAUTH_TOKEN`, and everything prefixed `ANTHROPIC_` or `CHELA_`, then pins `HOME`/`TMPDIR` into the workspace unconditionally (previously gated on `filesystem_active`) | The sanctioned `enabled: false` sandbox default had an undocumented side effect: the `filesystem_active` gate stopped redirecting `HOME`, so model-controlled `bash` saw the real `$HOME` — where `credentials.json` lives. Neither branch cleared inherited env either, so `ANTHROPIC_API_KEY` / `ANTHROPIC_AUTH_TOKEN` / `CHELA_HOME` were readable by any tool call. Prefix matching rather than an exact list so a future `ANTHROPIC_*` secret does not start leaking the day it is added. This is a scrub-list, not an allowlist — `PATH` still passes through because `sh -lc` needs it; a full allowlist belongs with the v1 policy engine |

Non-vendored changes in the same round, recorded for traceability:

- **F1** (`.github/workflows/ci.yml`) — refs now reach `bench-separation-gate.sh` through an
  `env:` block instead of `${{ }}` interpolated into `run:`. GitHub substitutes expressions
  textually before bash runs, so a branch named `$(<x)` plus a committed file `x` containing
  `bench/x` made Rule B treat it as a bench branch — the Goodhart guard was bypassable by the
  very executor it constrains. Verified before/after against the real script. New
  `scripts/workflow-injection-gate.sh` + `ci/test-workflow-injection.sh` make the "no `${{ }}`
  in `run:`" rule mechanical rather than a comment, and `ci/test-bench-separation.sh` gained
  metacharacter-branch cases.
- **F2** (`crates/chela-kernel/src/config.rs`) — both integer env vars now go through the same
  `positive_usize` / `positive_u32` validators as the config-file path. `CHELA_MAX_OUTPUT_TOKENS=0`
  was previously accepted while `"max_output_tokens": 0` was rejected, and a zero would have
  reached every provider request as `max_tokens: 0`. Parsing is split into "get a u64 from this
  source" and "narrow it, rejecting zero" so the two paths cannot drift again. Added `apply_env`
  and `load()` test coverage (both had none).
- **F6** (`scripts/vendor-blobs-digest.sh`, `ci.yml`) — `BLOBS.sha` ships in the same PR it
  validates, so on its own it is self-certifying: edit a vendored file, regenerate the list, go
  green. The expected SHA-256 of `BLOBS.sha` is now a workflow literal, which can only change via
  a reviewed workflow edit. `ci/test-vendor-audit.sh` simulates the laundering attack and asserts
  the binding rejects it.
- **F7** (`crates/chela-kernel/src/config.rs`) — `default_home()` returns `Result` and fails
  closed; `ChelaConfig::defaults()` follows, with `defaults_in()` for callers supplying a home.
  The old relative `./.chela` fallback put the credential store inside the model-visible
  workspace.

### R1 follow-up — CI wiring gap found in my own R1 work (2026-07-25)

`scripts/workflow-injection-gate.sh` and `ci/test-workflow-injection.sh` were written for
F1, passed locally, and were reported green — but were never added as workflow steps. The
F1 regression guard was therefore unenforced: `${{ }}` could have gone back into a `run:`
block and CI would have stayed green. Self-reported before R2 rather than left to be found.

Fixed by wiring both into the `check` job (first, before `cargo check` — the gate protects
the workflow that runs every other gate), and by adding `ci/test-gates-wired.sh`, which
fails when any `scripts/*gate*.sh`, `scripts/vendor-*.sh`, or `ci/test-*.sh` is absent from
every `run:` step. Negative-tested with a throwaway unwired script. My earlier
"4/4 self-tests ok" claim described a local run, not CI coverage; CI ran three.

### R2 C1 — gates degraded to a skip on a missing dependency (2026-07-25)

`scripts/workflow-injection-gate.sh` and `ci/test-gates-wired.sh` did
`except ImportError: sys.exit(0)`. With PyYAML unavailable the security gate printed a
skip notice and **exited 0**, so CI went green having parsed nothing. Reported by R2 and
independently reproduced here with a `PYTHONPATH` shim whose `yaml.py` raises.

Both now exit **2** with a clear message — a missing dependency is a failure, never a skip.
Exit 2 distinguishes "gate is broken" from "gate found a violation" (exit 1). The workflow
also installs PyYAML explicitly rather than trusting the runner image to keep shipping it.

`ci/test-gate-dependencies.sh` (new) makes this class impossible: it auto-discovers every
gate importing a third-party Python module, runs it with that import forced to fail, and
asserts a non-zero exit — so a future Python gate is covered without anyone remembering.
It also fails if it discovers *no* such gates, since a silent zero would make it vacuous.
Negative-tested by re-introducing `sys.exit(0)`.

Two further degrade-to-pass paths found in the same audit and closed:

- `scripts/loc-gate.sh` — `count_loc` wrapped `find`/`grep` in `2>/dev/null … || true`, so a
  crate whose sources could not be read counted as **0 LOC and passed its budget**. The
  blanket suppression is gone and a crate with no `src/` directory is now an explicit
  failure. Negative-tested by moving a crate's `src/` aside.
- `scripts/vendor-audit.sh` — the upstream cross-check still degrades when the claw-code
  repo is absent, which is **accepted and bounded**: `BLOBS.sha` remains fully enforced.
  Documented in the script rather than left to look like an unreviewed skip. (See the R2 M1
  entry below for the limits of the digest binding.)

### R2 addendum — H2 / M1 / L1 / L2 (2026-07-25)

#### R2-H2 — F5's stated goal was not met; claim corrected and confinement added

**The claim.** `bash.rs` asserted `HOME` is pinned because the real `$HOME` "is exactly
where credentials.json lives" — implying `harden_env!` protects the credential store. It
does not. The file tools never pass through it. Corrected in the doc comment, which now
states plainly that `harden_env!` is defense-in-depth against env-var scraping and **not**
a credential boundary. Same class as the F4 false claim: a security comment asserting an
untrue property is worse than no comment.

**The hole.** Reproduced before fixing: with the v0 permission stub allowing everything and
`normalize_path` applying no confinement, `read_file {"path": "<abs>/.chela/credentials.json"}`
returned the OAuth access **and** refresh token outright — no bash, so `harden_env!` was
never in the path.

| Date | File | Change | Why |
|---|---|---|---|
| 2026-07-25 | crates/chela-tools/src/file_ops.rs | `normalize_path` now canonicalizes **then** confines to the workspace root (new `workspace_root()` + `confine_to_workspace()`); out-of-workspace paths fail with `PermissionDenied`. `grep_search`'s default base path uses the canonical root | Upstream omitted confinement because Claude Code gates file access through a permission engine; chela's v0 stub allows everything, so confinement has to sit at the primitive until the v1 engine takes over. Canonicalizing first is what makes `../` escapes and out-of-workspace symlinks fail closed — both resolve to a real path outside the root. PSak ruled this v0 scope: it is code this PR already modified, and M2 puts live OAuth credentials on disk |
| 2026-07-25 | crates/chela-tools/src/bash.rs | `harden_env!` doc comment rewritten: added an explicit "This is NOT a credential boundary" section naming both reasons (file tools bypass it; pinned `HOME` is cosmetic without filesystem isolation) | The previous wording asserted a protection the code did not provide |

Verified end-to-end after the fix: absolute path to the credential store → rejected; `../`
escape → rejected; in-workspace relative and absolute reads → unaffected. Six confinement
tests cover absolute-outside, `../`, out-of-workspace symlink, prefix-sibling
(`/workspace-evil` must not pass a naive `starts_with` on the string), edit + grep
confinement, and the in-workspace happy path.

**Accepted residual — do NOT attempt to fix in v0** (PSak ruling): `/proc/<pid>/environ` of
the parent still exposes the pre-scrub environment, and pinning `HOME` is cosmetic without
filesystem isolation, since a child can still name any absolute path. Both are inherent to
the sanctioned `enabled: false` sandbox default. The real boundary at bench time is the
external bwrap wrapper (Phase 0 design, PR#7/#13). Recorded here so the v0 posture is not
mistaken for containment.

#### R2-M1 — the F6 "out-of-band binding" is in-band; claim corrected

**Correction to the F6 entry above.** It described `EXPECTED_BLOBS_SHA256` as an
"out-of-band anchor" that "can only change via a reviewed workflow edit". For
`pull_request` events GitHub runs the workflow **from the PR head**, so that literal is
PR-controlled. One PR can tamper a vendored file, regenerate `BLOBS.sha`, print the new
digest, paste it into `ci.yml`, and `ci/test-vendor-audit.sh` will read the same literal
back and agree by construction.

What the mechanism actually buys: protection against **accidental drift** and **naive
tampering**. It is **not** a deliberate-tamper anchor. Compounding factor:
`bench-separation-gate.sh` counts only `^crates/` and `^bench/`, so the gate files
themselves are ungated.

Deliberately **not** papering over this with a fake fix. The current compensating control
is human review of the `.github/workflows/**` diff — a workflow edit is executable gate
logic and is never safe-class, which is now stated rather than implied. A real anchor
(repo/environment variable outside PR reach, branch-protection required check, or CODEOWNERS
on `.github/**`) needs repo-admin settings the executor does not hold; filed as
**gobikom/chela#21**.

#### R2-L1 — token leak on the error path

| Date | File | Change | Why |
|---|---|---|---|
| 2026-07-25 | crates/chela-providers/src/error.rs | `ApiError::InvalidApiKeyEnv` now carries a new value-free `EnvVarProblem` (`NotPresent` / `NotUnicode`) instead of `std::env::VarError`; `From<VarError>` discards the payload at the boundary | `VarError::NotUnicode` holds the raw `OsString` and **both** its `Display` and its `Debug` print it, so an API key or auth token with non-UTF-8 bytes leaked verbatim through the error path — defeating F8's "no plaintext token in output or logs" goal. Not storing the value is stronger than formatting around it: there is nothing left to print by accident |

#### R2-L2 — injection gate did not scan composite actions

| Date | File | Change | Why |
|---|---|---|---|
| 2026-07-25 | scripts/workflow-injection-gate.sh | Glob extended to `.github/actions/**/action.{yml,yaml}`; composite steps read from `runs.steps` as well as `jobs.<name>.steps` | A composite action's `run:` block executes exactly like a workflow's, so a `${{ }}` there is the same injection. Only `.github/workflows/*` was scanned. Self-test gained a composite-action fixture covering both the violation and the sanctioned `env:` form |

### R3 — check-then-use, gate-claim drift, and inverted dependency coverage (2026-07-25)

#### R3 vector 1 — TOCTOU on canonicalize-then-open (the confinement added in R2-H2)

R2-H2's `normalize_path` checked a *path* and then `read_to_string` used a *path*: two
resolutions, two objects. **Reproduced by winning the race**, not argued: a thread
alternating a workspace file between a real file and a symlink to an outside secret, with
`read_file` looping, leaked an out-of-workspace credential within ~10 successful reads.
Model-reachable — `bash` accepts `run_in_background: true`, so a detached child does the
swapping.

| Date | File | Change | Why |
|---|---|---|---|
| 2026-07-25 | crates/chela-tools/src/file_ops.rs | New `open_confined` / `open_confined_for_write` / `verify_handle_matches_path` / `same_object`. Open first, then prove the handle IS the confined path by comparing device + inode after re-resolving and re-confining. `read_file` reads through the handle; `edit_file` reads AND writes through one handle (`seek` + `set_len` + `write_all`) instead of re-opening by path; `grep_search` reads each file through `read_confined_file` | Once a descriptor exists, what it points at cannot change, so a later swap cannot affect the read. Re-resolving catches a swap that happened before the open; the inode comparison catches a swap-and-restore |

**Framing (security reviewer, adopted):** in v0 this is **boundary integrity, not an active
exfil path** — `bash` is unconfined by design and could read the target directly anyway. The
fix still ships because v1 confines `bash`, at which point this would become the last way
out, and because a boundary must hold on its own terms.

**Accepted residual — documented, not fixed:** a hardlink inside the workspace to an outside
file is "inside" by inode, so inode identity cannot see it (`openat2 RESOLVE_BENEATH` does
not close it either). Alongside the R2-H2 residuals (`/proc/<pid>/environ`, cosmetic `HOME`).

Tests: a **deterministic** assertion that `same_object` rejects a different object (chosen as
primary — a timing test can pass by luck and would be flaky in CI), plus the race harness
that previously leaked, kept as a regression signal that fails loudly if the window reopens.

#### R3 vector 2 / R2-L2 widened — action definitions anywhere

`uses: ./path` accepts any path, so scoping the scan to `.github/actions/` covered where
actions usually live rather than where they can live. A reviewer got a composite action past
the gate; so did I at `tools/my-action/action.yml`. Glob is now repo-wide.

Two things learned while doing it, both now comments in the script:

- Python's `**` does **not** descend into dot-directories, so a bare `**/action.yml`
  silently *dropped* `.github/actions/**` while adding non-dot paths. Caught by the
  existing self-test; the explicit `.github/` globs are required, not redundant.
- `bench/fixtures/`, `target/`, and `vendor/` are excluded. The fixtures are a deliberately
  vulnerable evaluation corpus — a repo-wide scan would otherwise fail the gate on our own
  test data.
- Noted for later: `with.script` on `actions/github-script` is a JS sink even though `with:`
  is otherwise safe. Unused today, so a comment rather than code.

#### R3-1 — the loc-gate degrade fix had no regression test

Two reviewers independently reverted `scripts/loc-gate.sh` and found `ci/test-loc-gate.sh`
still printed ok. A fix to a gate is not done until the gate's own test would catch its
removal.

- `ci/test-loc-gate.sh` gained a missing-`src/` case and an unreadable-source case. The
  fixture needs **both** a crate directory and a `loc-budget.toml` entry, or it trips the
  not-in-allowlist branch and tests the wrong thing. Verified it now catches a revert.
- `scripts/loc-gate.sh` no longer aborts mid-run on an unreadable file (which skipped every
  later crate *and* the total check, so one permission error could mask a second real
  breach). It reports a clean named failure, evaluates every crate, and **refuses to print
  an ok total** when any crate could not be counted — a partial sum understates the real
  figure, which is the gate lying in the safe direction.
- The self-test hit the same `pipefail` trap as the earlier SIGPIPE bug: the gate exits
  non-zero by design, so `gate | grep -q` reported the gate's status. Documented at the top
  of the file.

#### R3-2 / security (b) — dependency coverage inverted

The grep discovery in `ci/test-gate-dependencies.sh` did not match `import glob, yaml` — a
**comma** — so `ci/test-vendor-audit.sh` was silently excluded while the script's own output
claimed full coverage. Reviewers also evaded it with `python3 -c` one-liners and `importlib`.
Partial discovery is worse than none: the non-vacuity guard catches ZERO discovery, not
PARTIAL.

Discovery is gone. Every gate now runs under the shim and must hard-fail or be named in a
short justified allowlist, so evasion requires editing a reviewed file — the same discipline
as `loc-budget.toml`. Also:

- `THIRD_PARTY_MODULES` is a list, not one hardcoded name.
- External tools (`jq`, `yq`) are shadowed with a 127 stub. **Stated limit:** shadowing
  defeats invocation but not `command -v` probing, so a `command -v jq || exit 0` gate still
  slips through. Forward coverage only — no gate uses these today.
- A third bucket, `NOT_DEPENDENCY_TESTABLE`, holds gates that require arguments and so exit
  non-zero regardless. Counting those as "hard-fails on a missing dependency" would inflate
  coverage with a result the shim never influenced — the same overclaiming this file exists
  to stamp out.
- A planted lazily-importing silent-skip probe asserts the runner would flag it, and the
  run fails if the probe does *not* exit 0 under the shim (which would mean the shim stopped
  working and every result above was meaningless).
- `ci/test-vendor-audit.sh` now hard-fails with a readable message instead of an unhandled
  traceback.

#### R3 security (a) — the corrected claim had only landed in PATCHES

A reviewer executed the F6 laundering end-to-end — backdoor a vendored file, regenerate
`BLOBS.sha`, update the digest, same PR — and **every gate printed PASS**, including a
self-test line asserting the binding "defeats BLOBS.sha laundering". The residual itself is
accepted via #21; the defect was that four places a reader actually looks still asserted the
disproven claim while PATCHES said otherwise. **The tree contradicted itself, and the false
version was the one inside the executable gate and the one CI printed on green.**

Corrected in all four: `scripts/vendor-audit.sh`, `scripts/vendor-blobs-digest.sh` (including
its title line), `.github/workflows/ci.yml`, and the success message in
`ci/test-vendor-audit.sh`. All now say: catches accidental drift and post-hoc tampering,
**not** same-PR laundering; see #21.

#### R3 security (d) — unpinned install upstream of every security gate

`pip install pyyaml` ran before every gate. Dead code on ubuntu-latest, which is exactly why
it had to be safe if it ever fired. Now `pip install --require-hashes -r
ci/gate-requirements.txt`, pinned to `pyyaml==6.0.2` with the sdist SHA-256 taken from the
PyPI API (sdist only, so pip builds from source rather than accepting any of ~40 wheels).

### R4 — reachability, path discovery, supply chain, and two patterns worth naming (2026-07-25)

#### Two patterns, recorded as patterns rather than as incidents

These each cost multiple rounds. They are written here for whoever writes the next gate,
with no name attached, because in every instance the author believed they were doing the
safe thing at the time.

**A string-prefix test standing in for a component relationship.** Three appearances:
`/workspace` vs `/workspace-evil` passing a naive `starts_with` in path confinement; then
`".github".startswith(".git")` pruning the entire workflows directory, so the injection gate
printed `ok: 0 run: steps`. Both failed *silent and green* — the same shape as the LOC gate
counting 0 LOC and passing. Compare path COMPONENTS, never string prefixes. When you write
an exclusion list, this is the bug you are about to write.

**A DIAGNOSTIC requirement mistaken for a CONTROL.** The rule "every gate prints its
denominator" was adopted after a gate reported success on an empty scan. Auditing it found
all five gates already satisfied it — and three would still have said ok on a denominator of
**zero**. Printing a number puts a claim on screen; refusing on zero decides what may
happen. The first is easy to write while meaning the second, precisely because it feels like
enforcement as you write it. Both now exist: the denominator is printed *and* a zero is
refused, with a distinct exit code so "discovered nothing" cannot hide inside "found a
violation".

**A corollary on exclusions.** The `bench/fixtures` exclusion was justified by a story about
what those files contain. The story happened to be true — verified only in round five, when
the two real `action.yml` files turned out to genuinely carry `run:` + `${{ }}`. For four
rounds the exclusion was correct by luck rather than by verification, and an assumed
residual is indistinguishable in the artifact from a proven one while being completely
different in kind. **Verify the premises of an exclusion the same way you verify the
exclusion.** (Contrast the hardlink residual, which was proven by making it leak.)

#### R4-2 — an exclusion may never apply to a path CI executes

An action planted at `bench/fixtures/evilaction` and reached via
`uses: ./bench/fixtures/evilaction` passed clean: the exclusion answered "is this file ours
to police?" with a path test, when the question is "does CI execute it?".

| Date | File | Change | Why |
|---|---|---|---|
| 2026-07-25 | scripts/workflow-injection-gate.sh | Every scanned file is parsed for local `uses: ./…`; targets resolve (directory → `action.yml`/`action.yaml`, or a direct `.yml` for reusable-workflow calls) and are force-scanned even under an excluded prefix. Iterated to a **fixpoint**, and the whole parsed document is walked rather than known step locations | Reachability is transitive, so the closure is the correct object — a single hop is just a longer blind spot, and `ci → clean action → evil action under exclusion` defeats a one-pass version. `jobs.<id>.uses` is a reachability edge even though it is not a step |

#### R4-3 — the sdist pin enlarged the surface it claimed to shrink

Pinning the sdist only, on the reasoning that it meant fewer artifacts to verify, was wrong
in the dangerous direction. Installing an sdist triggers a PEP 517 build whose isolation
fetches setuptools, wheel, Cython and packaging fresh from PyPI — unpinned, unhashed — and
**executes** them upstream of every security gate. A reviewer measured it: 1 verified
artifact plus 4 unverified code-executing ones.

Now wheels only: `--require-hashes --only-binary :all: --no-deps` against
`ci/gate-requirements.txt`, which carries the manylinux x86_64 wheel hashes for cp310–cp313.
No sdist is listed, so a missing wheel fails loudly instead of silently re-opening the hole.
Verified in a throwaway venv: PyYAML installs and **no build backend appears**. The claim in
the file is corrected too — the claim was a defect independent of the fix.

#### R4-4 — the inversion still discovered by pattern, just a different one

Replacing import-shape discovery with `ls scripts/*.sh ci/*.sh` swapped it for path-shape
discovery. A real gate at `ci/lib/sneaky-gate.sh`, wired into `ci.yml` as a step, was never
tested while both harnesses printed unqualified full coverage. Reproduced here before fixing.

Closed by construction rather than by a wider pattern: enumeration is recursive, **and**
`ci/test-gate-dependencies.sh` now cross-checks the other direction — it parses every `run:`
step and fails if a script CI actually invokes was not exercised under the shim. Verified by
narrowing enumeration deliberately: 10 reverse-check violations reported. `ci/test-gates-wired.sh`
enumerates recursively too.

#### R4-5a / R4-5b — fixtures, and keeping corrections corrected

| Date | File | Change | Why |
|---|---|---|---|
| 2026-07-25 | ci/test-workflow-injection.sh | Fixtures for a plain non-`.github` path, three dot-directories outside `.github`, excluded trees, `uses: ./` reach (direct and transitive), and a vacuous run | Without a non-`.github` fixture a silent revert to the `.github`-scoped glob passes clean — the regression that already shipped once. Verified the suite now catches that revert |
| 2026-07-25 | scripts/claim-drift-gate.sh, ci/test-claim-drift.sh | New. Fails if any of 6 disproven phrasings reappears in an executable or CI-visible file, **and** if any of 7 corrections is missing from the file that carries it | Four claims in this PR asserted properties the code lacked, and every time only human review caught the drift. Deleting a correction is the same regression as restoring the false claim, which is why the required-phrase half exists — otherwise "fixing" the gate means erasing the text. `PATCHES.md` is deliberately out of scope: a dated log must be able to record what was corrected. The gate and its own self-test are exempt because they HOLD the phrases rather than ASSERT them — listed explicitly so widening that requires an edit |

Note on writing the drift gate: a banned phrase must not appear even inside a quotation
explaining that it was wrong, because a grep cannot tell a quotation from a claim. One
correction was reworded to paraphrase rather than quote.

**A fifth site, found by reading the CI output rather than the source.** The workflow STEP
NAME still read "vendor snapshot digest (out-of-band binding)" — the disproven framing, on
the single most-read surface there is, printed in the CI UI beside a green tick. It survived
four rounds of correcting that exact claim in comments because nobody greps step names.
Renamed, and both wordings added to the BANNED table so the step name is now covered by the
same mechanism as the comments. This is the argument for the drift gate in miniature: the
claim had been corrected everywhere someone thought to look.

#### Verified sound by R4 (recorded so the evidence is not lost)

The TOCTOU fix held under 300,000 race attempts with 0 leaks; `edit_file` wrote through the
verified handle with the out-of-workspace target byte-intact after 120,000 attempts;
`grep_search` leaked nothing across 400 walks. A reviewer also confirmed the deterministic
test was the right primary: neutering only `same_object` while leaving re-canonicalisation
intact was **not** caught by the race harness in 100,000 iterations. A timing test can pass
by luck; that is why it is the complement and not the proof.

### Record split — R5 escalation outcome (2026-07-26)

PR #20 hit the declared five-round fix-loop cap. Escalated to นุด (chela#22), who approved a
SPLIT. This record (record one) carries the vendored kernel plus only the gates its own
acceptance criteria depend on; the review-grown meta-gates move to record two with the eight
outstanding findings and a fresh review budget.

Why: R4 and R5 found **zero** defects under `crates/`. Findings by origin across the five
rounds — kernel 6, 2, 1, 0, 0 versus gates 2, 3, 7, 6, 6. The kernel converged; the gate
scaffolding did not. The scaffolding is ~6% of the diff (1,713 lines / 15 files against 8,880
kernel and 16,813 vendor) and produced 100% of the last two rounds' findings. Two kinds of
work with different risk profiles were sharing one review budget.

**Stays here** (AC-required, 611 lines): `loc-gate.sh` (AC1), `vendor-audit.sh` (AC1+AC2),
`vendor-blobs-digest.sh` (F6 residual), `bench-separation-gate.sh` (AC10 / Goodhart guard 3),
their self-tests, and `ci/gate-requirements.txt` with its `install gate dependencies` step —
`ci/test-vendor-audit.sh` imports PyYAML, so that step is load-bearing here.

**Moves to record two** (1,042 lines): `workflow-injection-gate.sh`, `claim-drift-gate.sh`,
`test-workflow-injection.sh`, `test-claim-drift.sh`, `test-gates-wired.sh`,
`test-gate-dependencies.sh` and their six `ci.yml` steps. Recoverable verbatim from `d26eeae`
— nothing was rewritten, only relocated.

Partition verified against the dependency graph before pushing: no record-one file imports or
invokes anything on the move-list, and every real dependency runs record-two → record-one,
which is the direction that survives a split. The single cross-reference was a comment in
`ci/test-vendor-audit.sh`, reworded to state the property and point at chela#22 rather than a
filename absent from this record — a pointer to a file that is not here reads as "handled
over there" when nothing here handles it.

#### Four accepted residuals, open until record two lands

None of these is softened, and all four are consequences of the split rather than of the
kernel work.

**(a) No gate on this record checks any workflow `run:` step for expression interpolation
— 10 steps, 0 scanned.** The `env:` indirection fix stays here, so the *demonstrated* hole
(a branch named `$(<x)` defeating `bench-separation-gate.sh`) is closed. What left with
`workflow-injection-gate.sh` is the check that stops a new one appearing anywhere in the
file, including the `vendor-audit` and `loc-gate` steps.

The earlier wording of this residual named only `bench-separation` and read as though the
loss were scoped to that one gate. Two careful readers scoped it differently — a reviewer
signed it off as already covering the general loss, while I read my own sentence as too
narrow — and a sentence admitting both readings is not a residual statement, it is an
invitation to infer. The count is here so nothing has to be inferred.

**(b) No mechanical check that this record's own gate steps are wired into CI.** A gate that
is never invoked proves nothing, and that property was enforced by `test-gates-wired.sh`.
Until record two lands, "are the five gate steps still in `ci.yml`" is a human reading
`ci.yml`.

**(c) No mechanical protection for the corrected claims this record carries.** Weighted
highest of the four: the failure mode is silent, it recurred five times in this PR, and one
instance survived four rounds precisely because it sat in a workflow step name that nobody
greps. Two distinct properties are lost, and the counts differ:

- **7 files** lose the *correction-present* check (`claim-drift-gate.sh`'s REQUIRED table):
  `scripts/vendor-audit.sh`, `scripts/vendor-blobs-digest.sh`, `ci/test-vendor-audit.sh`,
  `.github/workflows/ci.yml`, `ci/gate-requirements.txt`,
  `crates/chela-tools/src/bash.rs`, `crates/chela-providers/src/oauth.rs`.
- The *disproven-phrase-absent* check is lost across the whole scanned scope, which is wider
  than those seven: `scripts/`, `ci/`, `crates/`, `.github/`, plus `vendor/MANIFEST.md` and
  `NOTICE`.

Compensating control, named rather than assumed: at merge time PSak (L2) greps this record
for every BANNED phrase by hand and records the result on the PR. The protection is manual
and attributed, and reverts to mechanical when record two lands.

**(d) No dependency-skip check for this record's gates.** A separate property from (b):
`test-gates-wired.sh` answered "is this gate wired?", `test-gate-dependencies.sh` answered
"does this gate hard-fail rather than silently skip when a dependency is missing?". Seven
record-one scripts were classified by it. Losing one does not imply losing the other, so
these are two residuals and not one.

#### S1 — a vacuity guard that could never fire

`scripts/loc-gate.sh` is AC1 evidence and shipped with a dead guard. With an empty `crates/`,
bash left `crates/*/` literal, the loop body ran once, and `CRATES_SEEN` incremented **before**
the allowlist check — so `CRATES_SEEN -eq 0` was unreachable. The gate still exited non-zero
via the not-in-allowlist branch, so this was never a bypass; what it did do was print
`LOC-GATE ok:   total = 0 / 25000` — an ok total for a measurement of nothing, one commit
after I claimed to have closed exactly that shape, in the gate where I claimed to close it.

Fixed with `shopt -s nullglob` plus a crate-count check **before** the loop, because a guard
cannot live inside the bookkeeping it guards. A second check fails a zero total even when
crate directories exist. Regression test added and verified to catch a revert of the fix.

This is the **fourth** instance of claim-exceeds-delivery in this PR, and the first inside an
AC-required gate. My PATCHES sentence "refuses to print an ok total when any crate could not
be counted" was true for the uncountable-crate case and false for the no-crates case, and I
wrote it as though it covered both.

#### On R5-F1, in my words

I wrote a false claim into the docstring of the matcher inside the file whose entire purpose
is catching false claims, one round after building the claim-drift gate. `invokes()` documents
"True when path appears in COMMAND position, not merely as a substring" and never checks
position — `echo "scripts/workflow-injection-gate.sh is covered elsewhere"` returns True.
`strip_comments` closed the `#` hole and I never asked what else reaches a token without
executing it.

The useful part for whoever reads this next is not that the docstring was wrong. It is that I
wrote it while actively building the machinery to catch exactly that error, which means the
pattern survives direct attention on it. Assume it is present in your own work and look for
it mechanically; do not rely on knowing about it. The fix is on record two (F1 is one of its
eight findings).

### Record one, round 1 of a fresh budget — two criticals in AC-required gates (2026-07-26)

Neither was pointed at by any of the five earlier rounds. Both reproduced locally before
fixing.

#### The unifying diagnosis (PSak, adopted): enumerate versus verify

Both criticals are the same bug in two gates. Each **enumerates what exists** and never
cross-checks against **what should exist**:

- `loc-gate.sh` looped `crates/*/` and never asked whether every `[budgets]` key was seen.
- `vendor-audit.sh` looped the blobs recorded in `BLOBS.sha` and never asked whether the
  recorded list was complete, or even non-empty.

Every vacuity guard added across five rounds asks *"did I measure zero?"*. None asked *"did
I measure everything I was declared to measure?"* — **a guard against zero is not a guard
against incompleteness, and incompleteness is the failure that looks exactly like success.**
Zero is visible in the output; a missing item is not, because the total still looks
plausible. Both fixes therefore drive the check from the DECLARED set rather than adding
another zero-check.

#### C1 — a budgeted crate could vanish and the gate would pass

Deleting `crates/chela-policy`, which has a `loc-budget.toml` entry, produced every remaining
crate `ok` plus `total = 7960 / 25000` at **exit 0**.

| Date | File | Change | Why |
|---|---|---|---|
| 2026-07-26 | scripts/loc-gate.sh | New pre-loop pass over `${!BUDGET[@]}` failing when a budgeted crate has no directory | The existing loop enumerates what exists, so it structurally cannot notice absence. Both directions now checked: declared-but-absent, and present-but-unbudgeted |

#### C2 — the vendored-code governance passed on nothing

With the snapshot deleted and `BLOBS.sha` truncated to its header comment, the audit printed
`pristine: 0 vendored files match their recorded blobs` and **exited 0** — while the same run
printed `BLOBS.sha still enforced`. It asserted it was enforcing, on green, in the run that
proved it was not.

| Date | File | Change | Why |
|---|---|---|---|
| 2026-07-26 | scripts/vendor-audit.sh | Refuses an empty recorded list outright; new declared-vs-present pass failing when any MANIFEST-mapped upstream source is absent from the snapshot; `mapped: 0` (L1) is now a failure rather than an `ok` | Two independent guards, so the refusal does not rest on one. The MANIFEST-driven check catches a deleted snapshot even if `BLOBS.sha` were regenerated to match it, because the MANIFEST still declares what should be there |

**The new check immediately found a real defect in the record it was added to protect.** The
MANIFEST declared the OAuth-bootstrap source as `rusty-claude-cli/src/main.rs`; the actual
upstream path is `rust/crates/rusty-claude-cli/src/main.rs`, and the short form does not
exist upstream at all. The blob SHA was correct, so the right file was vendored — only the
recorded path was wrong.

**Origin: the approved plan's extraction map**, which wrote that one row without the
`rust/crates/` prefix every other row carries; the shorthand was copied into the MANIFEST
verbatim. AC1 requires the mapping row to carry the source path, so **AC1 read green for five
rounds while citing a file that does not exist** — and nothing caught it because nothing
cross-checked the declared side. The enumerate-versus-verify diagnosis landing on the
document that ordered the check. Corrected in both the mapping table and the F1 narrative.

#### M1 — `count_loc` misdiagnosed a legitimate file and malformed the path

Found while verifying a fixture; independently confirmed by a reviewer. `grep -c -v` exits 1
when nothing matches, which for this pattern means *"the file has no non-blank lines"* — a
legitimate zero. Inferring "unreadable" from that exit code made the gate **reject a blank
placeholder module and blame the filesystem for it**: wrong in both directions at once, since
it blocked something valid and reported the wrong cause, which is the harder failure to
debug. The path also rendered as `crates/x//src`.

| Date | File | Change | Why |
|---|---|---|---|
| 2026-07-26 | scripts/loc-gate.sh | `count_loc` rewritten: readability checked explicitly with `-r`, `grep`'s no-match exit treated as a zero count, a real error caught by validating the output is numeric; `${1%/}` strips the glob's trailing slash | Correct behaviour is that a crate whose `.rs` files are all blank counts zero, passes its budget, prints `ok`, and lets the aggregate guard decide. Distinguishing "no countable lines" from "cannot read" required not inferring either from an exit code that means neither |

#### S1 fixture — a test that would have passed for the wrong reason

The first corrected fixture used a `src/lib.rs` of only blank lines, intending to reach the
post-loop zero-total guard. It does not: that construction makes `count_loc` **fail**, so the
crate takes the could-not-be-counted branch, and the reverted gate still exits 1 via *"total
not evaluated"* — a different guard entirely. The fixture would have flipped to FAIL on the
revert and been recorded as proving the post-loop guard while proving the UNCOUNTED branch.

**A fixture that passes for the wrong reason is worse than a missing fixture, because a
missing one is visible.** It demonstrates that the property is protected while telling you
nothing about the protection you are testing, and it ships wearing a green tick. This is why
every check added in this PR has a non-tautology assertion.

The only construction that isolates the post-loop guard is a budgeted crate with `src/`
present and **no `.rs` files at all** — the one shape where `count_loc` succeeds returning
zero. Verified: shipped exits 1 naming the zero total, reverted prints the `ok` total and
exits 0. The fixture asserts the failure, that the guard under test fired, that the
neighbouring branch did *not*, and that no `ok` total prints — exit code alone was
insufficient, since the blank-lines tree also exits 1.

New fixtures added for every gap above: budgeted-crate-deleted (C1), empty recorded list
(C2), empty crates tree (L1), blank-lines-counts-zero with no unreadable claim and no doubled
slash (M1). Each verified to catch a revert of its own fix, independently. A genuinely
unreadable file (`chmod 000`) keeps the real UNCOUNTED branch covered, since M1 means
blank-lines no longer reaches it. Per-case cleanup added: case 3's `chmod 000` fixture and
budget entry previously survived into later cases, which broke the first attempt at C1's.

### Record one, round 2 — ok lines that contradicted their own run (2026-07-26)

Message accuracy, not security: every one of these runs exited non-zero correctly. What was
wrong is what the output *said* while failing.

| Date | File | Change | Why |
|---|---|---|---|
| 2026-07-26 | scripts/vendor-audit.sh | `pristine:` and `upstream:` ok lines suppressed when their count is zero; the `declared:` line now counts sources FOUND rather than sources declared, and prints only when they match; the skipped-upstream note no longer claims "BLOBS.sha still enforced" when the list is empty | Three `ok` lines were printed in a run that had just failed, one to three lines below the failure that disproved them |

Concretely, in the C2 tree the audit printed:

- `ok: pristine: 0 vendored files match their recorded blobs` — an ok on a zero denominator,
  one line below `FAIL: ... records no blobs`. Exactly the L1 shape fixed for `mapped: 0` in
  the previous round; fixing one sibling and leaving the others is the inconsistency, not the
  severity.
- `ok: upstream: 0 recorded blobs match` — the same shape again, and not in the report. Found
  by reading the output rather than the finding list.
- `ok: declared: 16 MANIFEST-mapped sources present` — in the run reporting 16 of them
  **missing**. The counter incremented per declared row instead of per row found, so the
  summary contradicted the failures directly above it. This one is worse than a zero
  denominator: a zero is at least visibly empty, whereas a plausible non-zero total reads as
  corroboration.
- `BLOBS.sha still enforced` in the skipped-upstream note — true in the normal case, false in
  the run that had just proved it false, and printed as reassurance beside the failure. Fifth
  instance of the class, in a note written about honesty.

New fixture asserts, on the failing tree, that no `ok` line carries a zero denominator, that
no `ok` line contradicts a failure in the same run, and that the enforcement note is absent
when nothing is recorded. Verified to catch a revert.

The generalisable rule, since this is the third round it has surfaced in: **a summary line is
a claim about the run that produced it.** If a check failed, its summary is not "ok with a
small number" — it is absent. Suppressing on zero is the special case; the rule is that the
number must describe what was verified, not what was attempted.

## M2 — provider live, headless one-shot (2026-07-26)

### Vendored in this milestone

| Date | File | Change | Why |
|---|---|---|---|
| 2026-07-26 | crates/chela-providers/src/login.rs | New. `run_login`, `open_browser` and `wait_for_oauth_callback` from upstream `rusty-claude-cli/src/main.rs` — the flow M1 deliberately left behind after taking only the endpoint constants. Divergences AS OF THIS ENTRY: (a) the listener binds **before** the browser opens; (b) the listener has a 300s timeout; (c) the `state` comparison is constant-time and has tests. The M2 security review added two more (see the security entry below); the module doc holds the current list, unnumbered, so no total needs maintaining | (a) upstream opened the browser first, which drops the callback whenever the redirect wins the race against the socket. (b) upstream's `accept()` blocks forever, so an abandoned login hangs the process with no diagnostic. (c) see the CSRF note below |

### The `state` comparison — a carried R1 forward-note, now closed

M1 shipped `parse_oauth_callback_query`, which **returns** the callback `state` and compares
nothing; the comparison lived in the part of upstream's `main.rs` that M1 did not vendor. A
login flow without it accepts an authorization code from a callback it did not initiate,
which is textbook CSRF. Closed here, with three properties the upstream code has but never
tested:

- Verified **before** the code is touched, so an unverified code never reaches the token
  endpoint.
- Compared in constant time (`constant_time_eq`). The state is a bearer of trust for this
  flow; not leaking a prefix-match length through timing costs a dozen lines, so there is no
  reason to reason about whether the leak is exploitable.
- The mismatch error names the threat and echoes **neither** value — one is a secret this
  process generated, the other is attacker-controlled input.

### Written fresh in this milestone

| Dest | Purpose |
|---|---|
| crates/chela-transport/src/lib.rs | stream-json emitter, `#[non_exhaustive]` ARI event enum, §7 exit codes, 30s heartbeat |
| crates/chela/src/main.rs | CLI arg parsing, one-shot orchestration, exit-code mapping |
| ci/test-auth-negative.sh | AC4 scripted negative test |

### Interface requirements from the plan's "v1/v2 design inputs"

- **`#[non_exhaustive]` event enum** — the last outstanding M1 delta item, landed here.
  v0 emits seven variants; `thinking`, `policy_block`, `approval_request`, `compact` and
  `message_in` are named in design §7 and **absent rather than stubbed**, so nothing claims
  support that does not exist.
- **chela-context still owns all tool-output rendering.** `Event::ToolResult.output` is
  passed through unmodified, with a test that fails if transport ever shortens it. The module
  doc says where the logic belongs if someone reaches for a truncation constant here.
- **Session schema unchanged**, so it stays FTS5-ready.

### Kernel observer — a deviation worth naming

`TurnSummary` is returned at the *end* of a turn, so emitting `tool_call`/`tool_result` from
it would produce events timestamped after the work they describe: a stream that claims to be
live but is not. Added `TurnObserver` (all-default-method trait, no-op by default) so events
are emitted at the moment they occur.

Expressed in **kernel-native terms** — ids, names, strings — deliberately not in
transport's `Event`. The binary maps callbacks onto wire events. Having the kernel import its
own outermost layer would invert the design §4 layering for the sake of one conversion.

### `AnthropicRuntimeClient::with_auth`

The existing constructor resolved credentials internally, which flattens an auth failure into
"could not construct a client". The caller now resolves auth and passes it in, because that
distinction is exit 3 versus exit 10 and it is lost if resolution happens inside.

### AC4 — what the negative test actually proves

Three cases, all offline and deterministic (each fails before any network call): credential
absent, credential expired with no refresh token, and a **non-UTF8** credential env var.

The third case exists because of a coverage gap the test itself exposed. Cases 1 and 2 hit
named arms of the auth-error formatter; injecting a deliberate token leak into the *catch-all*
arm was **not caught**, because nothing reached it. The non-UTF8 case is the only offline path
that does — and it is the same path where `VarError::NotUnicode` used to print the raw value
(review R2-L1). Re-running the injection with case 3 present catches it.

"No plaintext token in output or logs" is asserted by seeding a **sentinel** token into the
credential store and grepping every byte the process wrote to stdout and stderr, plus a
prefix sweep for `sk-ant-*` in case a future credential is not the sentinel. The check ends
by proving it can find a known sentinel in a canary file — a leak detector that cannot detect
would report "no token found" for the wrong reason.

### M2 security review — five findings (2026-07-26)

All four fixes below verified in the code before changing anything. The fifth is a tracking
item, deliberately not patched.

#### M2-1 (medium-high) — the authorize URL was logged in full

`login.rs` printed the complete authorize URL unconditionally, including `state` and
`code_challenge`. The reviewer walked a real chain from there: a local attacker reads both,
starts their own authorization against the same public `client_id` reusing the stolen
challenge, races a `/callback` in with the stolen state, and chela persists an
**attacker-account** token at 0600 — after which the agent runs inside their account and every
prompt and tool output flows there.

argv exposure via the browser opener is partly inherent to loopback OAuth CLIs. The
unconditional `eprintln!` was ours, and it turned a spawn-window leak into a permanent one in
whatever log captures stderr.

| Date | File | Change | Why |
|---|---|---|---|
| 2026-07-26 | crates/chela-providers/src/login.rs | Log the authorization **host** plus our own redirect URI. The full URL appears only in the browser-failed fallback, where a human must read it to continue, prefixed with a warning that it carries a one-time secret | A log line lives forever. The argv bound was stated too tightly: `xdg-open` **execs** the browser with the URL, so on a cold start the browser process carries `state` and `code_challenge` in its command line for its whole lifetime, readable by any process of the same UID — not merely "for the spawn". Both leaks are real; only the argv one is unavoidable while the browser is launched by URL. Its consequence is bounded to denial of the login, since the PKCE verifier never leaves this process |

#### M2-2 (medium) — a forged error ended the login, and its text reached the terminal

Two defects in one block, and the first is worth naming precisely: the error branch returned
`Denied` **before** state verification, while three lines below it sat my own comment *"Order
matters: verify state BEFORE touching the code."* That comment is true about the code path and
its spirit is false about the block immediately above it — a comment that reads as a guarantee
while the adjacent branch violates it.

Consequences: any local process could end a login unauthenticated with
`/callback?error=x&error_description=…`, and the description was percent-decoded and printed
verbatim — ANSI escape and newline injection into the operator's terminal from an
unauthenticated peer.

| Date | File | Change | Why |
|---|---|---|---|
| 2026-07-26 | crates/chela-providers/src/login.rs | `wait_for_oauth_callback` → `wait_for_verified_callback(listener, expected_state)`. State is verified **first**, for error and success callbacks alike; unverified callbacks are answered, counted and ignored, and the wait continues to the deadline instead of ending on the first connection. New `sanitize_for_terminal` strips non-printable characters and bounds length; applied to `error` and `error_description` before they reach a message | Nothing that fails verification may affect the outcome — in either direction. A hostile peer can no longer deny the flow, and cannot steer the terminal of whoever is running it |

Tests: a forged error and a forged code are each ignored while the real redirect still wins;
escape/newline/carriage-return injection is neutralised with the readable text preserved and
the escape shown rather than dropped; padding is truncated so it cannot scroll the real
message away.

#### M2-3 (medium-low) — `localhost` advertised, `127.0.0.1` bound — **THIS FIX WAS A REGRESSION**

Kept in place, uncorrected above the line, because the mistake is the record.

The change made `loopback_redirect_uri` return `http://127.0.0.1:{port}/callback`, citing
RFC 8252 §8.3. **It broke the login.** See "the R2-F3 regression" below. The security concern
was real; the remedy was wrong, and it is now solved by binding both addresses instead.

| Date | File | Change | Why |
|---|---|---|---|
| 2026-07-26 | crates/chela-providers/src/oauth.rs | ~~`loopback_redirect_uri` now returns `http://127.0.0.1:{port}/callback`~~ **REVERTED 2026-07-26** — restored to `http://localhost:{port}/callback`, the registered form | The reasoning below is sound and does not survive contact with the authorization server, which rejects any redirect URI not registered against the client_id. Upstream used `localhost` because that is what is registered, not because it had not read the RFC |
| 2026-07-26 | crates/chela-providers/src/login.rs | `bind_loopback_listeners` binds BOTH `127.0.0.1` and `::1`; `accept_any` polls every listener | Keeps the property the RFC advice was reaching for — no loopback address left for a squatter — while respecting a constraint the RFC cannot know about |


#### M2-4 (low-medium) — the credential directory took the process umask

The credential **file** was already `O_CREAT|O_EXCL` at 0600. The **directory** was created by
`create_dir_all` at the ambient umask, so a lax umask (containers, CI images) leaves
`$CHELA_HOME` group- or world-**writable** — and whoever can write the directory can rename
their own store over ours, substituting a token without ever reading the one they replaced.

| Date | File | Change | Why |
|---|---|---|---|
| 2026-07-26 | crates/chela-providers/src/oauth.rs | New `create_private_dir`: `DirBuilder` with mode 0700 for a fresh directory, and **repairs** the mode when the directory already exists | Repairing matters as much as creating — the common case is a store left by an earlier run under a different umask. Test covers both paths |

#### M2-5 — **gobikom/chela#24: closed by chela#103 M1b's `HeadlessPolicy`**

`allow_all` plus unsandboxed `bash` was a documented v0 residual from M1. It was bounded then
because nothing was on disk to lose. M2 is where it became reachable: a real token sits in
`$CHELA_HOME`, `chela -p` is non-interactive, no `bwrap` wraps a direct invocation, and the
token is readable by absolute path — so `harden_env!` does not help, because scrubbing
environment variables and pinning `HOME` does not prevent `cat <abs path>`.

M1b (`crates/chela-policy/src/lib.rs`) closes this with two layered controls:

- **L1 — structural capability denial (this is what discharges #24):** `HeadlessPolicy`
  denies the `bash` capability outright — terminating the run with `ExitCode::PolicyBlock`
  (2) — whenever credentials are present and chela's own filesystem confinement
  (`chela_tools::sandbox`) is not active. It also fails closed against a `PolicyContext`
  that was never measured — treated the same as one that measured credentials present, NOT
  the same as one that measured none. `--policy allow-all` is the auditable opt-out #24 AC1
  asks for; selecting it bypasses this engine entirely, and doing so while credentials are
  present now emits a `policy_waived` record on the wire.
- **L2 — credential-negative matrix (defence in depth, NOT a boundary):** once `bash`
  clears L1, a best-effort argument scan denies six enumerated vectors (direct read,
  `find`/`-name`, shell expansion, interpreter-embedded path, redirect/copy, base64), plus a
  per-call request to widen filesystem confinement (`dangerouslyDisableSandbox`,
  `filesystemMode: "off"`) while credentials are present. This is bypassable by construction
  (variable indirection, nested `sh -c`, byte-dump tools, runtime-decoded paths, a planted
  symlink — tracked in gobikom/chela#112) and must never be described as closing or
  preventing credential exfiltration on its own.

**gobikom/chela#114, found and closed within this PR:** `--policy` auto-detect originally
triggered only on chela's own `$CHELA_HOME/credentials.json` (M1a, deliberately — keying it
on the read-only Claude Code fallback store too would have made every bench run, which
ro-binds that path, auto-select `headless`). PR #109 (merged before this one) made the bench
harness pass `--policy allow-all` explicitly, so auto-detect no longer runs for it at all —
the narrower trigger was protecting nothing while leaving a run authenticating purely via the
fallback store unpoliced. `any_known_credential_exists` (`crates/chela/src/main.rs`,
formerly `chela_own_credentials_exist`) now checks every store `PolicyContext` already did,
closing that gap. Verified before widening: `origin/main`'s `bench/run.py` passes
`--policy allow-all` explicitly, and no other invoker of the `chela` binary was found.

**AC4 does not cover this** and must not be read as doing so: AC4 is about the auth *failure*
path not leaking a token into output or logs. It says nothing about a successful run's tool
surface being able to read the credential file — that is what L1/L2 above address.

#### Verified clean by the same review (recorded so the evidence is not lost)

State comparison, PKCE, `O_CREAT|O_EXCL` 0600 with sync-then-rename, no newly introduced type
needing redaction, exit-3 text carrying no token, and the AC4 sentinel-plus-canary test.

### M2 review round 3 — unbounded HTTP, undelivered streams (2026-07-26)

Both HIGH findings are the same shape as each other, and as something already fixed once in
this milestone: **a bound applied at the place the problem was noticed, not at the place the
problem lives.**

#### M2-R3-1 (high) — the only HTTP client in the repo had no timeouts

`reqwest::Client::new()` sets no connect, read, or total timeout, and that client serves both
the OAuth token exchange and every live provider turn. A black-holed endpoint left the process
alive for ~31s, dying only to OS-level TCP retry — a duration chela neither controls nor
reports. A connection that *establishes* and then stalls mid-response had no bound at all.

**The shape worth naming.** `login.rs`'s own header says upstream's `accept()` blocks forever
and hangs the process with no diagnostic, and I fixed it — **at the loopback socket**. The same
defect sat in the network call the entire flow depends on, and the fix never reached it. That is
the fix-the-discovery-site pattern (`.github` glob, `bench/fixtures` scoping) landing on the
metric the project is graded by: the bench measures **stalls**, so an unbounded HTTP call is a
stall generator underneath every task.

| Date | File | Change | Why |
|---|---|---|---|
| 2026-07-26 | crates/chela-providers/src/client.rs | New `build_http_client()` with `connect_timeout` 10s and `read_timeout` 120s, used by every constructor; `TOKEN_EXCHANGE_TIMEOUT` 30s applied as a whole-request bound to both token-endpoint calls | `read_timeout` is an **inactivity** bound, deliberately not a total one — a total `timeout()` would kill a long but healthy streaming turn, which is the defect a naive fix introduces. A whole-request bound is safe for the token exchange because it is a single small round trip |

Tested by the mechanism, not by the clock: a listener that accepts and then goes silent, with a
short per-request timeout, must produce a timeout **error** within seconds. Waiting out the
production 120s would be a worse test than none. A second test asserts the constants are set and
ordered, so a future edit cannot quietly restore reqwest's unbounded default.

#### M2-R3-2 (high) — a delivered-nothing run could still exit 0

`emit_lossy` printed any non-`BrokenPipe` error and **discarded the Result**, while
`run_one_shot` derived its exit code purely from the logical outcome. Reproduced against
`/dev/full`: both the `error` and `turn_end` writes failed with ENOSPC and the process still
exited on its logical code.

The success branch is the one that matters. For a binary whose entire contract is NDJSON on
stdout, **exit 0 has to mean the stream was delivered**, not that the turn logically succeeded —
otherwise a consumer that received nothing is told the run was fine.

| Date | File | Change | Why |
|---|---|---|---|
| 2026-07-26 | crates/chela-transport/src/lib.rs | `StreamEmitter` carries a shared `delivery_failed` flag, set by `emit_lossy` on any non-`BrokenPipe` error, readable via `delivery_failed()`, plus `note_delivery_failure()` for failures that are not emit errors | Shared across clones, so a failure in the heartbeat thread is visible to the caller that decides the exit code |
| 2026-07-26 | crates/chela/src/main.rs | Both the success path and `fail()` return `ExitCode::Internal` when delivery failed | An undeliverable stream outranks the logical outcome: if the error event itself did not land, the caller learns nothing from the code we intended |

`BrokenPipe` is deliberately **not** a delivery failure — the consumer chose to stop reading
(`| head` is the ordinary case) and failing the process for that would break normal use. Verified
live: `> /dev/full` now exits 10 where it previously exited on its logical code.

#### M2-R3-3 (medium) — the `code`-field conflation

Found independently by this round, and confirmed by a second party. Already fixed in this batch:
`provider_auth` for absent/expired, `credential_unreadable` for the corruption class, pinned per
case in the AC4 test.

#### M2-R3-4 (low) — a discarded panic payload

`Drop for HeartbeatGuard` did `let _ = handle.join()`. No path panics today, but a payload cannot
be propagated out of `Drop`, so it is now **recorded** rather than dropped: a dead heartbeat
thread marks a delivery failure. Silently swallowing it would mean the thread the bench stall
detector reads could die and still produce a clean exit.

#### Stale count corrected, and the sweep found two more

The `login.rs` module doc asserted "three divergences" when there were five. Fixed — and made
**underivable by hand**: the list is now unnumbered, so adding one leaves nothing to maintain.

Sweeping for the same shape found the identical stale total in `vendor/MANIFEST.md` and in the
dated `PATCHES.md` entry, neither of which I would have caught by fixing the file I was told
about. `crates/chela-tools/src/bash.rs` asserted "two divergences", which was *correct* — made
unnumbered anyway, because the shape is the defect and the value being right today is luck.

### M2 security review round 2 — six findings (2026-07-26)

Two of these are mine twice over: finding 1 is a regression introduced BY the round-1 fix,
and finding 6 is a defect that only became reachable because of it.

#### R2-1 (medium) — the deadline became unreachable, and one peer could own the loop

The round-1 instruction was "keep accepting until the deadline instead of dying on the first
bogus connection". The intent was right; the shape I built created the opening. The pre-fix
version returned on the first connection, so neither defect existed before.

Two symptoms, and it matters that they turned out to be **one cause**:

- the deadline was evaluated only in the `WouldBlock` arm, so while connections keep arriving
  `accept()` returns `Ok` every pass and `TimedOut` is never reached;
- `handle_callback_stream` ran INLINE on the loop thread and blocked the full 10s read timeout
  on a peer that connected and sent nothing — serial head-of-line blocking.

The second is what makes the first exploitable. Inline handling kept the accept backlog
permanently full, which is precisely the condition under which `accept()` never returns
`WouldBlock`. I found this while trying to prove my own regression test could fail: reverting
the deadline check ALONE still passed, because with handling off the loop thread the loop
drains fast enough to hit `WouldBlock` and time out correctly. Only reverting both reproduces
it. A test that had shipped on the first result would have been a fixture passing for the
wrong reason.

| Date | File | Change | Why |
|---|---|---|---|
| 2026-07-26 | crates/chela-providers/src/login.rs | Deadline evaluated at the TOP of every iteration; results drained before the check so a callback that landed is never discarded by it | The deadline is a property of the wait, not of the socket being idle, so it does not belong inside one arm of the match |
| 2026-07-26 | crates/chela-providers/src/login.rs | Each callback handled on its own thread, `MAX_CONCURRENT_CALLBACKS` = 16 in flight, `CALLBACK_READ_TIMEOUT` cut 10s → 2s | Bounds what one peer can consume without letting a flood spawn unbounded threads; over-cap connections are closed, and a slot frees within the read timeout so it cannot wedge |

Two regression tests, **both verified to fail against the genuine pre-fix shape** — the flood
test reproduces at 15s past a 3s deadline. The flood test runs the wait on its own thread with
a bounded `recv_timeout`, because a test that simply called the buggy function would HANG
rather than fail, and a regression has to be reported rather than waited on.

#### R2-2 (medium-low) — the 0700 repair only ran on the path that does not run

`create_private_dir` had exactly one caller, `write_credentials_root`. A normal `chela -p` run
loads a credential and never writes one unless a refresh fires, so it read the token out of a
still-lax directory and used it; the repair fired only AFTER the substituted token had been
sent. The fix was for the substitution threat and was absent from the path that actually runs.

Now verified before the first READ. Only an EXISTING directory is checked — a read must not
conjure `$CHELA_HOME` into being, and a read-only home should still be able to report "not
logged in". Added `ensure_not_substitutable` for the credential FILE: a group- or
world-writable file, or one we do not own, is refused with an error naming the fix.

**Not theoretical here.** `~/.chela` on this host was mode **775** with a 0600 file inside —
the exact configuration described, live, on the box the milestone is being built on.

Read permission is deliberately not policed, and the two stores differ: chela's own directory
is repaired, Claude Code's is checked but never chmodded, because it is not ours to modify.

This tightened real behaviour — two existing tests failed because their fixtures used
`fs::write`, which lands at the umask (0664). Group-writable is exactly what is now refused,
so the fixtures were modelling a store that must not be accepted; they now write 0600.

#### R2-3 (low-medium) — the directory path was a chmod primitive

`create_private_dir` used `exists()`, `metadata()` and `set_permissions()`: three path-based
calls, every one of which follows symlinks, with a race between each pair. In exactly the
environment the repair targets — lax umask, writable parent — a planted symlink made this a
chmod-to-0700 primitive against any directory the process could reach.

The FILE path already got this right with `create_new` + `O_EXCL` in M1. The directory path
did not, which is the same fix-the-site-you-noticed pattern as finding 1.

Now: refuse a symlink outright, then `fstat`/`fchmod` through an open descriptor, and confirm
via dev+ino that the descriptor is the same object `symlink_metadata` inspected — the same
technique the file path already used. Ownership is checked too, since a directory someone else
owns can be 0700 and still be theirs to replace. The test asserts the symlink TARGET's mode is
untouched, which is the property, rather than merely that an error was returned.

**New direct dependency: `libc`**, for `geteuid()`. Already in the tree via reqwest/tokio, so
this adds a direct edge rather than new supply-chain surface.

#### R2-4 (low) — sanitisation at construction, not at emission

`LoginError::Denied` sanitised `error` and `error_description` where they were built, so the
module header's claim that provider text is sanitised was true of the callback and FALSE of
the token exchange: `LoginError::Exchange` carries `ApiError`'s Display, which renders the raw
response body, and `main` printed it verbatim. Fixed at the emitting site, so the property
holds for every variant including ones added later.

I enumerated every print path in `crates/` rather than fixing the one I was pointed at. Only
`main.rs` login failure carried remote text to a terminal; `login.rs`'s unparseable-callback
message renders an `io::Error` or a `&'static str`, and the authorize URL is our own. The
NDJSON path is safe by construction — `serde_json` escapes control characters.

#### R2-5 (low) — two claims broader than delivery

"An unauthenticated peer can no longer end the login, in either direction" was not accurate.
`state` travels in the authorize URL, `open_browser` puts that in a command line, so a local
process reading `/proc/*/cmdline` can echo the real `state` back with `error=access_denied`
and it verifies. PKCE kills the success half — the verifier never leaves the process — so the
residual is **denial of the login by a local reader of argv**, not credential theft. Reworded
to say that.

The PATCHES argv note bounded the exposure to "for the spawn". `xdg-open` **execs** the
browser with the URL, so a cold-start browser carries `state` and `code_challenge` in its
command line for its whole lifetime. Corrected in place.

**The pattern, named.** Both are claims slightly broader than delivery, written inside the
commit that fixed that class. Frequent enough to be predictable, which makes it checkable:
before writing an invariant into a header, grep every path that could violate it, and if the
paths cannot be enumerated, scope the sentence to what was actually checked. Applied above.

#### R2-6 (medium) — reachability classified as an auth fault

`classify_auth_failure` swallowed `ApiError::Http` into the `provider_auth` catch-all. `Http`
covers connection-refused, DNS failure, TLS failure — and the token-exchange timeout added in
round 1. It reaches there on a normal startup: an expired-but-refreshable token triggers
`refresh_oauth_token`, whose `.send()` maps every reqwest error to `Http`. An operator with a
down network was told to run `chela login`, which cannot fix it.

**Why this one is worth more than its severity.** Before round 1 that call had no timeout, so
it HUNG — the misclassification was unreachable because you never got that far. Making the
call fail fast walked it straight into the gap in the classifier. Two independently-correct
fixes, an emergent defect from their interaction, and no review of either fix in isolation
could have found it. That is the argument for reviewing a batch as a batch.

New code `provider_unreachable`, framed as check-connectivity-and-retry. AC4 case 5 pins it,
using `127.0.0.1:1` so the case is hermetic despite needing an unreachable endpoint — stated
in the case comment so nobody "fixes" it later for appearing to touch the network.

**Decided by the orchestrator (2026-07-26): exit 3 stays.** §7's vocabulary is fixed and small,
and exit 3 reads correctly as "could not establish provider authentication", which covers
no-credential, bad-credential and could-not-reach-the-auth-endpoint alike. AC4 is NOT reshaped.
The `code` field carries the actionable distinction — see "Exit codes are coarse triage" below,
which states plainly that a consumer holding only the exit code cannot tell these apart.

### The R2-F3 regression — the most important result of M2 (2026-07-26)

A fix that passed every gate this project has, and broke the product.

**What happened.** `chela login`, release build of `55f8062`, real browser, real account. The
flow reached the authorization server and the server refused it:

```
Redirect URI http://127.0.0.1:54545/callback is not supported by client.
```

**Cause.** M2's security review changed the advertised redirect URI from the vendored
`localhost` form to the literal `127.0.0.1`, per RFC 8252 §8.3. The RFC advice is correct in
the abstract. It is wrong here, because **the redirect URI is not ours to choose** — it is
registered server-side against the public client_id, and the registration accepts the
`localhost` form. What looked like a local implementation detail was half of a contract with a
server we do not control.

**What this cost, and what it bought.** Everything passed:

| Check | Result |
|---|---|
| Unit tests | 174 green |
| CI self-tests | 4/4 green |
| Independent review agents | 3, across two rounds |
| An agent reading *this exact line* | "oauth.rs:350 is a literal-IP format string with no `localhost` anywhere — Holds." |
| Structural proof the stream validator accepts our NDJSON | Passed |
| **The login** | **Broken** |

There was even a unit test asserting the literal IP and forbidding `localhost`. It passed. It
was pinning the defect.

Nothing in this repository could have caught it, because the fact that makes it wrong lives on
Anthropic's server, not in our tree. No amount of additional review, coverage or static
analysis would have found it — the information was not present to be found.

**Why this is the strongest evidence M2 will produce.** AC3's live leg was repeatedly at risk
of being satisfied by structural proof: the validator accepts our events, therefore the stream
is good. Had that substitution been accepted, M2 would have merged with a login flow that
cannot log in, and every gate would have reported success. Behaviour-over-code-presence is not
a stylistic preference here; it is the only check in the system with access to the relevant
fact. It cost one browser click to learn.

**The fix, deliberately not a revert.** Reverting alone restores compatibility and reopens the
::1 squatting gap, which was a genuine finding. Both, instead:

1. Advertise `localhost` — the registration decides, not us.
2. Bind BOTH `127.0.0.1` and `::1`, so whichever address the browser resolves lands on our
   listener and no address is left for a squatter. A failure on `::1` is non-fatal (hosts
   without IPv6 are ordinary) but is REPORTED, because a silent single-stack bind is exactly
   the condition the original finding describes.

**Confirmed on this host, and it is not academic:** `getent ahosts localhost` resolves to
`::1` first. Advertising `localhost` while binding only `127.0.0.1` — upstream's shape — would
have failed here too, just at a different point. Both parts of the fix are load-bearing.

A comment at `loopback_redirect_uri` now states that the value is registered server-side and
must not be changed on local reasoning alone, and the test pins `localhost` explicitly with the
server's rejection message quoted. The next reader of RFC 8252 will reach for the same change
for the same good reason; the constraint is written where they will hit it.

### Exit codes are coarse triage; `code` carries the action (2026-07-26)

Recorded because the asymmetry is a decision, not an oversight.

Design §7 defines a small fixed exit-code vocabulary. **Exit 3 covers every failure to
establish provider authentication** — no credential, unusable credential, and unreachable auth
endpoint alike. It reads correctly as "could not establish provider authentication" and is
deliberately not subdivided.

The `code` field on the `error` event carries the actionable distinction:

| `code` | Operator action |
|---|---|
| `provider_auth` | Obtain a credential — set `ANTHROPIC_API_KEY` or `ANTHROPIC_AUTH_TOKEN`. **NOT `chela login`** as of chela#103 M4: provider selection reads the environment only, so a stored credential no longer resolves this. The wording above was the emitted message until M4 removed the fallback that made it true |
| `credential_unreadable` | Repair the credential or its store; logging in again will not help |
| `provider_unreachable` | Restore connectivity and retry; the credential may be fine |

**Stated plainly: a consumer with only the exit code cannot tell these apart.** That is
intended — the exit code is for triage under a fixed vocabulary, and providing the actionable
channel is a large part of why M2 exists. A consumer that needs to act on the difference must
read the event stream, which is the interface designed to carry it.

### Placement deviation (approved)

| Date | Deviation | Why |
|---|---|---|
| 2026-07-25 | The extraction map placed `json.rs` and `usage.rs` in **chela-kernel** and `session.rs` in **chela-context**. All three instead live in **chela-context**, with chela-kernel depending on it and re-exporting `session`/`usage` | The mapped split is not expressible in Rust. Upstream `session.rs` imports `usage::TokenUsage` and `usage.rs` imports `session::Session` (mutual recursion, legal inside one upstream crate); `session.rs` also renders via `json`. Splitting them across two crates is a dependency cycle in either direction. Moving the shared leaf types down into a base layer is the standard fix and keeps the vendored files byte-identical apart from the modifications logged above; the rejected alternative — splitting `TokenUsage`/`JsonValue` out of their files to match the map literally — means permanent surgery on vendored code and a harder re-vendor at the next pin bump. Ruled APPROVED by PSak (L2) 2026-07-25; the approved plan has since been amended to match |

### Licence handling

| Date | Action | Why |
|---|---|---|
| 2026-07-25 | NOTICE corrected: claw-code is **MIT**, not MIT/Apache-2.0. Added `vendor/LICENSE-MIT-clawcode` with the standard MIT text attributed to the claw-code upstream | Verified at the pin: `rust/Cargo.toml` `[workspace.package]` declares `license = "MIT"`, and `git ls-tree -r f77886a` finds no LICENSE/NOTICE/COPYING file anywhere in the tree. Asserting a dual licence the upstream never granted is a legal-accuracy problem, not a docs nit. MIT requires the licence text to accompany substantial portions and upstream ships none, so chela preserves it conservatively on upstream's behalf. thclaws genuinely ships both texts and keeps MIT OR Apache-2.0. **Upstream compliance gap** — claw-code shipping MIT code with no licence file — is recorded in `vendor/MANIFEST.md`; filing an upstream issue is a นุด decision and deliberately not an M1 blocker |

## M3 — tool loop (2026-07-26)

M3 is a proving milestone: the loop, the five tools and the `tool_call`/`tool_result` events
arrived with M1 and were wired during M2. Three things below are new code, and each is here
because proving the existing code required it.

### Divergences from upstream introduced in this milestone

| File | Divergence | Why |
|---|---|---|
| `chela-kernel/src/conversation.rs` | A successful `done` tool call ends the turn. Upstream has no `done` tool and its loop ends only when an assistant turn contains no tool use | The approved plan's AC5 task is *read → edit → bash-verify → done*. Without a terminal `done`, the loop cannot stop on `done`, and an integration script has to supply an extra cooperating text-only turn — which means **the fixture ends the run, not the code under test**. That is a fixture passing for the wrong reason at the centre of the milestone. Terminal only on SUCCESS: a malformed `done` returns an error result the model can act on, because ending the turn on a failed call would strand a task on a typo with a summary indistinguishable from real completion |
| `chela-kernel/src/conversation.rs` | `TurnSummary` reports WHICH terminal condition fired — see the `TurnEnd` row below for the shape that shipped, and the exit-1 note for why it is not a success signal | Upstream's loop has one ending, so it has nothing to report |
| `chela-tools/src/lib.rs` | The provider-stream → kernel-event mapping is extracted from `AnthropicRuntimeClient::stream` into the public `assistant_events_from_stream`. Upstream inlines the equivalent mapping in its sub-agent driver | A test that drives a re-implementation of the mapping proves the re-implementation. The extraction makes the shipping path reachable without a socket, so the integration harness replays recorded SSE bytes through the real `SseParser` and the real mapping. **Pure move**: no mapping is left inline; `stream` collects the stream and calls the function, and keeps only its non-streaming fallback, which needs the client |
| `chela-tools/src/lib.rs` | `DONE_TOOL` is re-exported from `chela-kernel` rather than declared in both | The kernel is what acts on the name. Two constants could drift and the tool would silently stop ending anything |
| `chela-kernel/src/lib.rs` | The re-export block gains `DONE_TOOL`, `TurnEnd` | A governed PARTIAL file (`vendor/MANIFEST.md`), so it gets a row like any other. Logged after review pointed out that only the `chela-tools` half of the same change was recorded — the M1 precedent is that both sides of a re-export are entries |
| `chela-tools/src/lib.rs` | `assistant_events_from_stream` keys pending tool blocks by the wire `index`; upstream's equivalent keeps one pending tool | Found by the PR #29 security review. Interleaved content blocks made the single-pending shape drop one tool call outright and splice the dropped block's `input_json_delta` fragments into the surviving one — for `bash`, argument injection sourced from the model's own output. Nothing in the protocol promises sequential blocks. An unterminated block is now emitted rather than discarded, so a truncated call becomes a visible `is_error` result instead of a vanished intent |
| `chela-kernel/src/conversation.rs` | `TurnSummary.ended: TurnEnd` (`Done` \| `AssistantStopped`), replacing the `ended_by_done: bool` this PR first shipped | The bool reached no production consumer, so `turn_end.stop_reason` still said `"done"` for a turn the agent abandoned — the exact conflation terminal-`done` was added to remove, arriving on the wire as a false claim and feeding M4's grader. An enum because the two endings are different events, not one event and its negation; `context_exhausted` stays separate because exhaustion is measured after the loop and is not a reason it stopped. **`ended_by_done` no longer exists as a field.** It survives as a local variable inside `run_turn`, so a reader grepping the name will find hits — the row above used to describe the bool as current and was only caught by reading, not by grep |
| `chela-tools/src/lib.rs` | `AnthropicRuntimeClient::stream` gates its non-streaming retry on whether the RAW stream contained a `message_stop`, not on whether the mapped events contain one | Emitting unterminated tool blocks (row above) made the mapper's synthesised stop match the old predicate, which silently cancelled the retry: a truncated tool-only stream stopped being retried and its half-received JSON became permanent session history. Asking the wire is also the better question — whether the provider finished is a fact about the provider, not about our mapping. `tests/stream_fallback.rs` covers both directions over a loopback socket |
| `chela-tools/src/lib.rs` | `AnthropicRuntimeClient::with_base_url` | Added so the retry path above is testable without setting a process-global env var; two tests on two ports would otherwise race. It would also serve a self-hosted endpoint, but **nothing wires a flag or config key into it and nothing should until chela#31/#32 close** — a model that can read the credential store and also steer the base URL has a route to send it somewhere, not merely to read it (noted on #31) |

### What M3 does NOT deliver, stated because a comment in the tree implied otherwise

`chela/src/main.rs` carried: *"exit 1 is reserved for a failed task and becomes reachable when
M3 wires `done`."* M3 wires `done`. **Exit 1 remains unreachable FROM A COMPLETED TURN, and
that is not an oversight.** `done`'s schema carries only `summary` — there is no field in which
a model can report that the task FAILED — so a turn that completed and a turn the agent
abandoned arrive at the exit-code decision identically.

**Scope matters here and an earlier draft of this entry dropped it** (PR #29 review). Exit 1 is
reachable today, and was before M3: `run_one_shot`'s `Err` arm returns `ExitCode::TaskFailed`
(`chela-transport/src/lib.rs`, `ExitCode::TaskFailed = 1`) when the loop errors — the iteration
ceiling, or a stream that never stops. That arm predates M3 (present at `f049b72`). The claim
that was true and that this entry meant is the narrow one above; the unscoped sentence was
false, and being false in a governance document is worse than in a code comment, because the
point of this file is to be trusted without re-derivation.

Adding a success/failure field to `done` would have made the original comment true by inventing
a protocol shape with no upstream equivalent, purely to satisfy an earlier claim: the
claim-outruns-delivery defect run backwards. The comment was corrected instead, and points at
chela#28, which records the design options rather than pretending the answer is known.

What M3 *does* deliver on this axis is the distinction on the **event stream**, which is where
M2 established that actionable detail belongs: `turn_end.stop_reason` is now `"done"` only when
a `done` call succeeded, and `"assistant_stopped"` when the agent simply stopped emitting tool
calls. Before that fix the field said `"done"` for both, which is the same conflation one layer
out — and it is the field M4 grades runs from.

### Gap C — verified, not assumed, and its exclusions declared

The plan's non-foreclosure requirement 2 (*chela-context owns ALL tool-output rendering*) was
verified to hold as written; no M3 change was needed. `chela-context/src/render.rs` is the sole
renderer and truncator (`render.rs` `DEFAULT_MAX_OUTPUT_CHARS` at :20, `truncate_output` at
:68), and all five tools funnel through one private `render()` in `chela-tools/src/lib.rs`
(:210-215 at this HEAD). `bash.rs` and `sandbox.rs` contain no capping of their own.

Three paths that shorten data are **declared exclusions, not silent passes**:

| Path | Why it is outside the requirement's subject |
|---|---|
| `chela-tools/src/file_ops.rs` `apply_limit` | `grep_search`'s `head_limit`/`offset` — pagination the model asked for, declared in the tool's own JSON schema |
| `chela-tools/src/file_ops.rs` `read_file` | `offset`/`limit` — same: a window the caller requested, not a ceiling applied behind its back |
| `chela-kernel/src/prompt.rs` `truncate_instruction_content` | Instruction files in the system prompt. Prompt assembly, not tool output |

The requirement's words are "tool-**output** truncation/rendering paths". All three are
tool-*input* pagination or prompt assembly. Recorded here so a later reader does not have to
re-derive why they were passed over.

### A MANIFEST row that was false, and the check that could not see it (2026-07-26)

`vendor/MANIFEST.md` recorded `crates/chela-providers/src/error.rs` as **`COPY | byte-identical`**.
It was neither, and had not been since M2: 134 lines upstream against 290 here, carrying
`EnvVarProblem` and its redaction (PR #20 review R2-L1), the three `CODE_*` constants, and
`classify_auth_failure`. The row is corrected to `MODIFIED` with the divergence named.

**How it was established, since a governance record deserves better than an assertion.** The
upstream snapshot is on disk at `vendor/claw-code-f77886a/`, so the claim is directly checkable:

```
cmp vendor/claw-code-f77886a/rust/crates/api/src/error.rs crates/chela-providers/src/error.rs   # differ
cmp vendor/claw-code-f77886a/rust/crates/api/src/sse.rs   crates/chela-providers/src/sse.rs     # identical
```

`sse.rs` passing the same check is what makes the result evidence rather than a broken command:
a method that reported "differs" for everything would prove nothing.

**The row was not the finding.** `ci/test-vendor-audit.sh` passes on this tree and always has —
it never compares a `COPY` row against the snapshot sitting beside it, so a row can claim
byte-identical about a file that has diverged and no gate objects. That is the same shape this
project has repeatedly named: a check whose green means less than a reader assumes. Tracked as
chela#39, with the falsifiability requirement attached — any fix must be shown to fail when a
`COPY` file is modified.

Found while evaluating whether `error.rs`'s test module could be moved out of the LOC budget
(chela#40). The evaluation was abandoned; the discovery was not.

### The credential leak in the test suite (2026-07-26)

`crates/chela-providers/src/client.rs` is a governed vendored file (`vendor/MANIFEST.md`,
MODIFIED), so this gets its own dated section like every other security finding that touched one.
It was missing from the first version of PR #41 — the log recorded the incidental MANIFEST
correction and not the leak, which is this project's own standard cutting the other way: the
delivery exceeded what the governance log said (PR #41 review).

**What happened.** A failing assertion printed a live `sk-ant-` OAuth access token in plaintext.
Twice: first chela's own store, then — after that file was deleted — the Claude Code credential
every agent on the host runs on, identified by hash rather than by eye.

**Two defects, and the first is what made the second reachable.**

| Defect | Correction |
|---|---|
| `read_api_key_requires_presence` and `read_api_key_requires_non_empty_value` **removed** `CHELA_HOME` and `CLAUDE_CONFIG_HOME`. Removing them is not isolation: `default_home()` then resolves to `$HOME/.chela` and the fallback to `$HOME/.claude` — the real stores of whoever runs the tests. They passed only while neither file existed; the day AC3's login created one they began succeeding where they assert failure. CI has no such file, so green CI said nothing | `PinnedCredentialSources`, an RAII guard that pins the two stores to absent directories **and** clears `ANTHROPIC_API_KEY` / `ANTHROPIC_AUTH_TOKEN`, which are consulted first. `Drop` re-pins rather than unsetting, because unsetting restores the hazard for whatever runs next |
| `expect_err` rendered the credential it rejected. It requires `T: Debug`, and `read_api_key` returns `Result<String, _>` — the one credential-bearing result in the crate whose `Ok` is a bare `String`, every other one having a hand-written redacted `Debug` (PR #20 review F8) | `expect_auth_error<T>` discards the payload; `assert_credential_eq` does the same for the equality case, because `assert_eq!` renders both sides through its own `Debug` |

**What the fix is NOT, stated because the first version of the doc comment overclaimed it.** It
was written as "reintroducing the leak now requires ADDING a bound — visible in review".
`String: Debug` is already in std, so there was nothing to add and no visible edit would occur.
PR #41's security review compiled **four** counterexamples, none of which adds a bound anywhere:

| Bypass | Why it renders |
|---|---|
| `result.expect_err("…")` on `Result<String, _>` | the original leak verbatim — `String: Debug` is in std |
| a sibling helper taking `T: Display` | `Display` prints the same bytes |
| `assert_eq!(result.unwrap(), expected)` | `assert_eq!` renders BOTH sides through its own `Debug`. **This was live in PR #41** and now routes through `assert_credential_eq` |
| `expect_auth_error` itself | correctly discards — the control, without which the set proves nothing |

What is enforced is therefore a body-level discard inside two helpers, and it is **opt-in**:
nothing requires routing through them and no gate detects a bypass. The doc comment states that
scope and names the first bypass, because that is the call a future author reaches for; the rest
is here, where provenance belongs. The type-level fix — a redacted newtype, so the credential
cannot be printed by any macro — is chela#42.

Attribution, since the two results sound contradictory and are not: silent-failure-hunter proved
by mutation that the discard works; security-reviewer compiled the four bypasses. Both are true —
the guard holds for code that goes through it, and nothing makes code go through it. The claim
collapsed those into one, which is what made it false.

Worth recording as a pattern: the *design* survived adversarial review and the *claim about it*
did not. Two agents reached opposite-sounding conclusions and both were right — the guard works
for code that goes through it, and nothing makes code go through it.

### The LOC gate stops counting `#[cfg(test)]` (chela#40, decided 2026-07-26)

Decided by นุด with **no PR waiting on the answer** — PR #41 was merged under a one-time
exemption specifically so this could be settled on its merits rather than as an unblock. The
budgets in `loc-budget.toml` are unchanged; only the quantity being measured is.

**Why the measurement was wrong from the start.** `docs/DESIGN.md:273` gives the budget's
purpose — stopping scope creep back to a monolith — which is a claim about production surface.
The approved plan sized every budget from production projections (line 114: *"kernel ~2.1K/6K ·
tools ~2.5K/4K"*, derived from slimming a 4240-LOC upstream tool file). Test volume appears
nowhere in that derivation, and the gate counted production plus in-src tests. The mismatch
existed since the budgets were written; it only surfaced when the testing culture grew enough to
fill it.

**Two perverse incentives, both found by the gate binding on real work rather than predicted:**

1. `crates/<name>/tests/` sits outside `src/` and was free, but compiles as a separate crate and
   cannot reach private items — so the cheapest way to pass was to move tests where they test
   less, in a codebase whose review culture is built on private-path falsifiable testing.
2. On PR #41, narrowing a doc comment that a security review had proven false cost **+4 lines**:
   the honest scoped claim needs more words than the confident wrong one. At the moment a review
   proved a claim false, the cheapest way to satisfy the gate was to keep the claim short.

**Measured baseline after the change** (guard 4 — re-derived, not carried forward from the
issue's projections; the two independent measurements agree exactly):

| crate | production | excluded test | test % | budget | prod/budget |
|---|---:|---:|---:|---:|---:|
| chela-context | 1046 | 264 | 20% | 3500 | 30% |
| chela-kernel | 1233 | 959 | 43% | 6000 | 21% |
| chela-policy | 1 | 0 | 0% | 2500 | 0% |
| chela-providers | 2419 | 1596 | 39% | 4000 | 60% |
| chela-rpc | 1 | 0 | 0% | 1500 | 0% |
| chela-tools | 1519 | 618 | 28% | 4000 | 38% |
| chela-transport | 227 | 261 | 53% | 1500 | 15% |
| chela | 366 | 123 | 25% | 500 | 73% |
| **total** | **6812** | **3821** | **36%** | 25000 | 27% |

**Why the counting is a Python lexer and not a grep.** The extent of a `#[cfg(test)]` item means
matching its braces, and that is only correct if you know which braces are code. Rust nests block
comments; raw-string terminators depend on their opening hash count; `'{'` is a char literal
while `&'a str` is a lifetime, and treating the second as an unterminated literal blanks the rest
of the file. `scripts/loc-count.py` lexes once into a mask — strings, chars and comments blanked,
newlines preserved — and matches braces on the mask. `python3` is a hard requirement that fails
loudly; a gate that degrades to PASS on a missing dependency is the C1 defect already removed
from this file's neighbours, and `ci/test-loc-gate.sh` case 17 proves it fails.

**What is NOT enforced — and the first version of this disclosure was wrong, not merely
incomplete** (PR #43 review). The risk surface is not "code genuinely inside `#[cfg(test)]`". It
is **any position where the literal tokens `#[cfg(test)]` precede an item**, whether or not rustc
evaluates the attribute: this is a text scanner and it agrees with the compiler by construction,
never by consulting it. Macro laundering is the demonstrated instance — tokens inside or produced
by a `macro_rules!` body read here as an attribute and are not one to rustc.

That also breaks the mitigation as originally stated. Laundered lines are counted as *excluded
test LOC*, so guard 3's per-crate figure is **false**, not just incomplete. The baseline delta
added in review narrows it — a jump in excluded lines is at least a signal — but "excluded 1596"
must be read as *lines this scanner attributed to tests*, not as a measured quantity of tests.

Exclusion is also line-granular: a line holding both production code and the start of a test item
counts as test.

**Bodyless positions are excluded line-locally, not refused** (PR #43 round 2). A `#[cfg(test)]`
on a struct field, an enum variant, a match arm or a STATEMENT is legal Rust with no extent of
its own. The first fix refused the crate; that is denial-of-merge on valid code — the same defect
as the `extern crate alloc` false positive found in the same review — so the attribute's own line
is excluded, nothing more, and the position is reported. The safety property that matters, never
swallowing the following item, is secured by the zero width rather than by the refusal. This
deviates from the round-2 note, which asked for fields to keep failing while statements went
zero-width; drawing that line between two equally legal bodyless positions did not survive being
written down.

**Bounded to the attributed item, after review found it was not.** `#[cfg(test)]` on a struct
field, an enum variant or a match arm has no body of its own, and the first implementation
scanned forward for a brace or a semicolon — running into the NEXT item and deleting it from the
count. Measured: two added lines removed 407 lines from a crate, the crate still passed at 5/500,
and the file compiled without `--test`. The counter now requires the next non-attribute token to
be an item keyword and FAILS the crate otherwise, because excluding to the next brace deletes
production code from the budget while excluding nothing would silently disagree with rustc.

Two pre-existing weaknesses found alongside and filed rather than fixed here: the gate's file
set diverges from cargo's (symlinks, `#[path]`, `src/tests/`, `include!`) — chela#44 — and a
non-numeric budget value fails OPEN, reproduced at `chela = 900 / notanumber`, exit 0 — chela#45.

**The fixtures were the weakest part, and review proved it by mutation.** With the item check
removed entirely, the field and variant cases still PASSED — not because the intended check
fired, but because a different error carried the same generic substring their assertion grepped
for. And no case covered statement position at all, which is the one shape that fails SILENTLY
when the check is defeated: a count and exit 0. Every bodyless fixture now asserts exact
production and excluded counts, and the statement case exists. Re-running the same mutation now
fails them.

**Guards, each with its own fixture, each demonstrated red by its own mutation** (see the
round-4 entry below for the kill matrix and for the four fixtures that turned out to be dead). Cases 9 and 10 are a
pair and neither means anything alone: 600 production lines against a budget of 500 must still
FAIL, and the same 600 inside `#[cfg(test)]` must pass with `excluded 603` reported exactly. Then
one fixture per brace trap — nested `mod`, a `}` inside a string and inside a comment,
`#[cfg(test)]` on a bare `fn`, two `#[cfg(test)]` blocks in one file, lifetimes versus char
literals — each asserting exact production and excluded counts, because every one of those traps
fails by mis-locating the end of the item and shows up as a wrong number rather than an error.
"It passed" is not evidence for any of them.

### The LOC gate, round 4: the fixtures were the defect, twice over (2026-07-27)

Three review rounds raised severity rather than lowering it (0C/3H → 0C/4I → 3C/2H) for one
reason: the counter's correctness was verified by fixtures written from INTENT, and the fixtures
kept passing while the thing they named was broken. Round 3 demonstrated it — three deliberate
regressions were invisible to the self-test AND to the gate on real code.

**The structural answer is the whole-tree invariant** (`ci/test-loc-gate.sh` case 30). Every
per-crate production and excluded figure, and the total 6812 / 3821, asserted exactly against the
real tree. No fixture can be written around it: any change in counting moves it. It caught the
historical truncation bug twice — once when it was introduced, before any test existed for it,
and again when it was deliberately reintroduced in review.

It also closes the re-baselining hole. `[test_loc_baseline]` could be edited to match a buggy
counter's output for a byte-for-byte clean run, and `loc-budget.toml`'s own comment *instructed*
the reader to do exactly that. The comment is corrected, and the excluded figures are now pinned
in a second file, so laundering requires editing both in one commit.

**ACCEPTED RISK, stated rather than left implicit** (chela#40 guard 5, round-4 item 5): nothing
mechanically prevents a single commit that changes the counter, the baseline and the pinned
invariant together. What changed is that the numbers must move *in the diff*, in a file whose
purpose is to hold them still. That is a reviewability property, not an enforcement one, and it
is the honest limit of this approach.

**Every fixture is now demonstrated red by a specific mutation, individually.** Doing that found
four fixtures that could not fail at all:

| Fixture | Why it could not fail |
|---|---|
| lifetimes vs char literals | contained no `#[cfg(test)]`, so its counts were fixed whatever the lexer did |
| brace inside a char literal | the literal sat OUTSIDE the test item, so an unbalanced brace changed nothing |
| raw-string hashes | the raw string contained no `"`, so ignoring the hash count ended it in the same place |
| brace in a line comment | did not exist; fixture 12 covered a string and a block comment only |

All four were written believing they tested those properties. None did. They are the same defect
as the two the reviewers found, discovered by the same method — and the method is the point: a
fixture whose kill-mutation has not been demonstrated is a claim, not a check.

**One guard is honestly redundant.** Removing the explicit `-r`/`-x` check on `src/` fails no
fixture, because `find -L` reports the error itself and the crate fails on find's status. The
check is kept as defence-in-depth, and is recorded here as not load-bearing rather than left
looking proven.

### Round 5: a fixture that could not fail, for the fifth time — and why (2026-07-27)

Case 33 (const-generic) was rewritten in round 4 and still could not fail: deleting the entire
`>`-lookahead produced byte-identical output. The cause is the same one that made four earlier
fixtures dead, and it is worth naming as a rule rather than as five incidents.

**Wrapping the subject in `mod t { … }` puts the scanner at depth 1 before the interesting
construct is reached.** Every depth-0 branch — which is where the item-extent decisions live —
is then unreachable, and the fixture measures nothing. Four of the five dead fixtures had a
wrapper; the fifth had no `#[cfg(test)]` at all.

**The rule: a fixture for a depth-0 decision must attribute the item directly, with no wrapper.**
Case 33 is now `#[cfg(test)] fn helper() -> Foo<{ N }, { M }> { … }`, multi-line and
multi-argument, and goes red under both kill-mutations (delete the lookahead; narrow it back to
`>` only), each turning 2/7 into 6/3.

A `type X = Foo<…>;` fixture does NOT work for this and was rejected after being written: it
ends at its semicolon for reasons unrelated to the lookahead, so it cannot distinguish one from
the other.

**A rule was removed for failing the same bar.** Round 5 first added `SEMI_TERMINATED` — items
that always end at `;` and never have a brace body — as an exact alternative to the lookahead.
No fixture could distinguish its presence: the lookahead already covers every shape it was added
for. It was deleted rather than shipped, on the same standard this review applies to fixtures. A
code path no test can reach is a claim, not a mechanism.

**The multi-argument bug it was meant to fix is real and is fixed directly:** in
`Foo<{ N }, { M }>` the first argument's `}` is followed by a comma, so a lookahead accepting
only `>` ended the item there. A comma now counts too — no item legally ends `},` at depth 0.

**Artifact leak, fixed twice.** The self-test's banner claimed "Never leaves artifacts" while a
dozen scratch trees were removed only on the success path. The first fix — an array plus an EXIT
trap — still leaked one per run: `dir=$(new_scratch)` runs the function in a command-substitution
SUBSHELL, so the array append never reaches the parent. Scratch dirs are now named by a
PID-scoped prefix, which a subshell cannot lose. Verified at zero leaked directories after both
a failing and a clean run, on a server at 87% disk.

### chela#38 — the Claude Code credential fallback was dead on every host (2026-07-27)

`claude_code_credentials_path()` resolved to `~/.claude/credentials.json`. Claude Code writes
`~/.claude/`**`.`**`credentials.json`. And with the filename fixed the reader still failed: it
looked for a top-level `oauth` key where the real file uses `claudeAiOauth`.

**Fixing either alone changes nothing observable**, which is the property that let this survive
two milestones. The doc comment promised credential reuse; the code could not deliver it in the
environment it runs in; and the symptom — "not logged in" — is byte-identical to the truth,
"looked in the wrong place". M2's live login was very likely unnecessary for exactly this reason.

| Divergence | Why |
|---|---|
| Both filenames tried, dotted first | The dotted name is what Claude Code writes here, verified on disk. The undotted name is kept because it is what M1 looked for and dropping it would silently break any host where that IS the name |
| Both top-level keys accepted (`claudeAiOauth`, then `oauth`) | The first is the real file's; the second is chela's own spelling, so a hand-copied store still works |
| Unknown inner fields tolerated | Every real Claude Code credential carries `refreshTokenExpiresAt`, `subscriptionType` and `rateLimitTier`, none of which chela models. Rejecting unknown fields would fail on the only file this fallback exists to read |
| `CredentialSource` returned, and reported for the fallback only | "Found a credential at X" and "no credential anywhere" reached the operator as the same silence. Reported only for the fallback, because a line on every ordinary run is noise |
| PR #20 F3 preserved across two candidates: **absence advances, failure stops** | A candidate that is not there moves to the next; one that exists and cannot be read is an error naming it. Continuing past a failure would be that swallow reintroduced as "try the other one" |

**Verified on this host, without spending AC3.** Pointing `ANTHROPIC_BASE_URL` at a dead loopback
makes the credential resolve while no request reaches Anthropic:

```
chela: using the credential from the Claude Code store (read-only) at
       /home/openclaw/.claude/.credentials.json (key `claudeAiOauth`)
```

Then the turn fails on connectivity, as designed. No token appears in stdout or stderr.

**The tests live in `crates/chela-providers/tests/` and pin both stores.** PR #41 established why
the hard way: a test that reads the developer's real credential store printed a live OAuth token
into CI-visible output. Every fixture here constructs its paths rather than defaulting to them,
and the token values are sentinels — if one ever appears in a failure message, the assertion that
produced it is wrong.

Each fixture is demonstrated red by the bug it names: reverting the dotted filename, dropping the
`claudeAiOauth` key, and turning the failure-stops rule back into a swallow.

## Record two — gate hardening, the eight findings from the M1 arc (2026-07-27)

The 1,042 lines of review-grown meta-gates held back from record one (chela#22 split), restored
from `d26eeae` with the eight findings that were open when the split was made, and wired into
`ci.yml`. Files: `scripts/workflow-injection-gate.sh`, `scripts/claim-drift-gate.sh`,
`ci/test-workflow-injection.sh`, `ci/test-claim-drift.sh`, `ci/test-gates-wired.sh`,
`ci/test-gate-dependencies.sh`.

| # | Where | What was wrong | What it is now |
|---|---|---|---|
| F1 | `test-gates-wired.sh` `invokes()` | The docstring said "COMMAND position"; the code split each line on shell operators and accepted the name in ANY position. A live `echo` naming a gate counted as running it | The position is computed: a `run:` block is split into commands, assignments and interpreter prefixes are stepped over, and the first remaining word is the command. Heredoc bodies are stripped alongside comments, since they are data too |
| F2 | `workflow-injection-gate.sh` `resolve_local_use()` | `normpath(reference[2:])` sliced before normalising, so `.//path` became the ABSOLUTE `/path`, `isfile()` said False, and the target was skipped in silence | `normpath` runs on the whole reference; results outside the tree are reported rather than dropped |
| F3 | `claim-drift-gate.sh` `SEARCH_PATHS` | Omitted README.md, PROJECT.md, CLAUDE.md and docs/ while the header claimed "anywhere" | Those four are scanned, every declared path must exist, and every top-level entry must be classified as scanned or explicitly excluded |
| F4 | `claim-drift-gate.sh` banned scan | `grep -F` without `-i`; the exact step name the gate was written to catch returns under one capital letter | `-i` on the banned scan. The REQUIRED scan stays case-sensitive, deliberately: the capitals in "does NOT stop" are the correction |
| T1 | `ci/test-claim-drift.sh` | No fixture for the workflow-YAML surface, so a clean revert of `d26eeae` — step name and the two new BANNED entries together — went green in both the gate and its self-test | Fixtures for a banned phrase in a workflow STEP NAME and for a deleted correction in `ci.yml`, with the phrase spelled out literally rather than read from the table under test |
| T2 | both harnesses | No fixture proved discovery had to be recursive; reverting `find` to a flat glob still printed full coverage | Both enumerators take a root and are run against a planted tree containing `ci/lib/sneaky-gate.sh` and `scripts/deep/buried-gate.sh`. In a temp directory, never in the working tree |
| S2 | `test-gate-dependencies.sh` reverse check | `except (OSError, yaml.YAMLError): continue` swallowed an unparseable workflow, then the harness reported full coverage | The reverse check refuses, exit 2. A fixture plants a broken workflow in scratch, because the real tree parses and the branch would otherwise never execute |
| S3 | `workflow-injection-gate.sh` | An unresolved `uses: ./…` was dropped with no warning; a referenced action that existed but did not parse escaped as a traceback at exit 1, colliding with the documented "1 = violation" | Both are reported and exit 2, "the gate could not run". The self-test asserts the exact code, not merely non-zero |

**Two rules from the arc, applied rather than cited.**

*A guard against zero is not a guard against incompleteness.* Every vacuity guard in this tree
asked "did I measure zero?"; none asked "did I measure everything I was declared to measure?"
So each declared set is now checked against reality: `SEARCH_PATHS` entries must exist, `EXEMPT`
entries must exist, `NO_DEPS_ALLOWLIST` and `NOT_DEPENDENCY_TESTABLE` entries must name scripts
that exist, `NOT_A_GATE` and `INDIRECT` likewise, and `test-gate-dependencies.sh` asserts that
`checked + skipped` accounts for every enumerated script. A stale allowlist entry is not inert —
it protects nothing today and starts applying again the day a file takes that path.

*A summary line is a claim about the check that produced it.* `claim-drift-gate.sh` now prints a
line per phrase and per correction, and its counters record what was VERIFIED rather than what was
attempted. `test-gates-wired.sh` used to print "all 14 gates/self-tests are invoked by a CI step"
with `INDIRECT` entries inside that 14 and exempt from the check the sentence describes; direct
and indirect are now separate numbers.

**Every fixture is shown red by the mutation it names.** Restoring the any-position matcher fails
`named as the argument of a live echo`; restoring `normpath(reference[2:])` turns the `.//path`
fixture from exit 1 to exit 2; dropping `-i` fails the capitalisation fixture; reverting the two
step-name BANNED entries fails the step-name fixture; a flat glob fails the recursion probe in
both harnesses; restoring the swallowed `except` fails the broken-workflow probe.

Three fixtures were found to be passing for the wrong reason and were fixed before they counted.
`8e`–`8g` in the injection self-test declared workflows whose only step was the `uses:` under
test, so the zero-run-steps vacuity guard produced exit 2 whatever the resolver did; `8b`/`8c`
had the same shape and would have stayed green if force-scanning broke entirely. The
declared-but-absent fixture in the claim-drift self-test hid `docs/` by renaming it in place,
where the partition check caught it and the fixture would have passed with no declared-path check
at all — it now moves the directory out of the tree.

**End-to-end, on the attack F1 describes.** A tree with both injection-gate steps deleted and a
live `echo` naming them left behind:

```
pre-fix  (d26eeae): GATES-WIRED ok: matcher self-checks pass; all 14 gates/self-tests are
                    invoked by a CI step                                          exit 0
post-fix          : GATES-WIRED MISSING  ci/test-workflow-injection.sh
                    GATES-WIRED MISSING  scripts/workflow-injection-gate.sh       exit 1
```

**A ninth, found by running the suite against a clean clone rather than the working tree.**
`ci/test-auth-negative.sh` landed on main after this allowlist was written (record one, AC4), so
it arrived unclassified. In a clean clone it exits 0 under the shim and the harness correctly
called it a silent no-op; in the working tree it exited non-zero and the harness printed
`hard-fails when a dependency is missing`. Both runs were wrong in the same way: the script uses
no third-party Python module, and the second failure was cargo missing from PATH — a cause the
shim never established and the harness had no business naming. It is now allowlisted with that
justification, and an allowlisted script that exits non-zero is reported as indeterminate at
exit 2 instead of being counted as a hard-fail. The mutation that removes that branch prints
the false line again, on a host without cargo, at exit 0.

This is the same defect as S2 one level out: the evidence a check reports must be evidence it
gathered. It was invisible until two environments disagreed.

### PR #47 review — symlinks, and one probe that was not a probe

**CRITICAL: symlink traversal, four scripts.** Every enumerator in this record walked the tree
without following symlinked directories, which is the coverage question one mechanism below F3:
not only WHICH paths are declared, but whether the tool traverses what they contain.

Reproduced before fixing. With `ci/lib -> ../docs/.gatelib` planted, `ci/lib/sneaky-gate.sh` is
invocable by CI and `find scripts ci` returns nothing for it — `test-gates-wired.sh` printed
*all 14 verified invoked by a CI step* and `test-gate-dependencies.sh` never dependency-tested
it. With `docs/linked -> ../bench/leak`, `grep -r` found no banned phrase and `grep -R` found it.

| Script | Fix |
|---|---|
| `claim-drift-gate.sh` | `grep -rilF` → `grep -RilF` |
| `test-gates-wired.sh` | `os.walk(..., followlinks=True)` + (dev, inode) cycle guard + repo confinement |
| `test-gate-dependencies.sh` | `find` → `find -L`, plus a confinement check and an explicit error branch, since `find -L` exits non-zero on a filesystem loop |
| `workflow-injection-gate.sh` | same walk treatment; exclusions now apply to the RESOLVED path as well as the walked name |

**What followlinks does and does not buy, per script.** For `test-gates-wired.sh` and
`test-gate-dependencies.sh` the gap was exploitable: their roots are `scripts/` and `ci/`, so a
gate whose real home is elsewhere in the repository hid behind a link. For
`workflow-injection-gate.sh` the walk root is the repository root, so every real directory was
already reached under its own name — the change makes the symlink policy explicit and tested
rather than an accident of the walk root, and the executed path was already covered, because
`uses: ./link` force-scans through the link via `isfile()`. Both directions are now fixtures.

Two hazards arrive with `followlinks` and neither is handled by ignoring it. A link out of the
repository would scan somebody else's workflows as ours — `.prp -> ../prp-framework` is exactly
this shape in the working tree — so those are not followed, and are **reported and counted in
the summary line** rather than skipped in silence. And a link to an already-walked directory
enumerates its contents twice; directories are keyed by `(device, inode)` and visited once.

**A cycle does not hang, which is worse.** The first version of that fixture asserted the gate
*terminated* and would have passed with no guard at all: `os.walk` descends a loop until the
path exceeds `PATH_MAX`, and the resulting scandir failure is **discarded** by the default
`onerror=None`. The walk stops early, nothing is said, and the run prints ok. So the fixture now
asserts the file COUNT — 2 with the guard, 42 without — and both walks pass `onerror`, so an
unreadable directory is reported instead of vanishing. Permission-denied has the same shape and
is the likelier one in practice.

**HIGH: `command -v` counted as an invocation.** `command` is transparent, because
`command scripts/x.sh` really does run the script — but `command -v X` locates X and never
executes it, and the generic flag-skipping stepped over the `-v` and read X as the command word.
F1 again in a new costume, and live in this very file: the `EXTERNAL_TOOLS` note in
`test-gate-dependencies.sh` describes `command -v jq` as the probe shape that defeats shadowing.
`type`, `which` and `hash` need no entry — they are not transparent, so their arguments are
already read as data. Fixtures both ways: `command -v scripts/loc-gate.sh` is False,
`command scripts/loc-gate.sh` is True.

**Deferred, with the reviewer's agreement:** arithmetic expansion `$((...))` in the command
splitter, and basename collision between two gates with the same filename in different
directories. Neither has an instance in the tree today.

**One thing moved for a reason unrelated to the eight.** `test-gate-dependencies.sh` wrote its
silent-skip probe to `scripts/.gate-deps-probe.sh` — inside the working tree — and removed it on
the way out, leaving a stray executable behind on any early exit, where the two harnesses that
now enumerate `scripts/` recursively would report it as an unwired gate. It writes to a temp
directory instead. Nothing about the probe needed to live in the repository.

## fmt sweep + fmt gate (2026-07-29)

`cargo fmt --all` across the tree, and a `cargo fmt --all --check` step added before
`cargo check`. Both in one commit because each alone is unstable: a gate without a sweep fails
on its first run, a sweep without a gate drifts back (chela#30).

Twelve `.rs` files, formatting only — import reordering, line wrapping, and brace-wrapping a
match-arm body. Verified the way the issue asks for: re-run `cargo fmt --all` and confirm an
empty diff, rather than by reading the files. `cargo test --workspace` reports 203 passed
before and after, the same count.

**The pinned LOC numbers moved, and were re-pinned in the same commit.** This is the workflow
`ci/test-loc-gate.sh` documents at its whole-tree invariant, not an exception to it — but the
direction is worth stating, because "test LOC went up by 55" is the shape of the laundering
this baseline exists to catch:

| crate | test LOC | production |
|---|---|---|
| chela-kernel | 959 → 973 | 1233 → 1237 |
| chela-providers | 1628 → 1657 | 2531 → 2534 |
| chela-tools | 618 → 625 | 1519 → 1520 |
| chela | 123 → 128 | 366 → 362 |
| chela-context | unchanged | 1046 → 1043 |
| **total** | **3853 → 3908** | **6924 → 6925** |

Production total moved by one line. The +55 is rustfmt breaking long lines inside `#[cfg(test)]`
blocks — `login.rs` alone accounts for most of it, where a `format!` argument and a `let`
binding each wrapped onto a second and third line. No code moved into or out of a test module,
which is the thing the baseline is watching for.

Fixture 27 in `ci/test-loc-gate.sh` moved with it: its synthetic tree has 203 test LOC in
`chela`, so re-pinning that baseline from 123 to 128 changes the asserted delta from +80 to +75.
The number is asserted exactly, on purpose — a substring match there once passed against a
hardcoded +1.

---

## chela#31 — v0 security residuals (2026-07-30)

Four items from the PR #29 multi-agent review, none an M3 regression. Three land enforced;
item 1 lands **partial**, and the part that does not land is recorded as an open residual
below rather than as a fixed item. Commit trailer is `Refs #31`, not `Fixes #31`.

### Divergences from upstream introduced here

| Date | File | Change | Why |
|---|---|---|---|
| 2026-07-30 | crates/chela-tools/src/sandbox.rs | `CONFINEMENT_PRELUDE` — the `unshare --mount` namespace is now populated: tmpfs root, **recursively** read-only rbinds of `/bin /sbin /usr /lib /lib64 /etc`, rbind `/dev` with a private tmpfs over `/dev/shm`, fresh `proc`, rw bind of the workspace at its original absolute path, validated allow-list binds, then `pivot_root`. Upstream emits namespace flags only. | chela#31 items 1 & 2. `filesystem_active` reported `true` with nothing enforcing it; either enforce it or stop claiming it, and this enforces it. Treatment moves SLIM → MODIFIED in `vendor/MANIFEST.md`. |
| 2026-07-30 | crates/chela-tools/src/sandbox.rs | `filesystem_active` is derived from host capability, probed at runtime, instead of from request flags; `build_linux_sandbox_command` emits the prelude on exactly that condition; `CHELA_SANDBOX_FILESYSTEM_MODE` / `CHELA_SANDBOX_ALLOWED_MOUNTS` now report what was **enforced**, not what was requested. | chela#31 item 2. An env var that names a mode nothing implements is the same defect one level down. |
| 2026-07-30 | crates/chela-tools/src/bash.rs | Default timeout (120 000 ms) when `timeout` is absent, ceiling of 600 000 ms when it is present. Upstream applies a timeout only when one is passed. | chela#31 item 3. `bash {"command":"sleep infinity"}` hung the harness. The value is chosen, not inherited — the snapshot has no default to anchor to (`runtime/bash.rs:109` has the same `if let Some(timeout_ms)` shape); 120 s is Claude Code's own `bash` default. |
| 2026-07-30 | crates/chela-tools/src/bash.rs | `Command::output()` replaced with a capped read loop: 10 MiB combined stdout+stderr, child killed on exceed. New `BashCommandOutput.output_truncated` field, plus a note appended to stderr and `return_code_interpretation: "output_limit"`. | chela#31 item 3. `cat /dev/urandom` grew the process until OOM, before the 30k render ceiling could apply. Truncation is reported in the struct because a short result that reads as complete is a silent failure. Killing on the deadline also fixes a quieter upstream bug: wrapping `output()` in `timeout` abandoned the future and left the child running. |
| 2026-07-30 | crates/chela-tools/src/lib.rs | `bash` tool spec description and `timeout` schema now state the default and the ceiling. | chela#31 item 3. A limit the caller is never told about is a trap — `cargo build` legitimately runs past two minutes. **This ends the "4 specs verbatim" claim**: `vendor/MANIFEST.md` and the module doc are corrected in the same commit. Three specs (`read_file`, `edit_file`, `grep_search`) remain verbatim. |
| 2026-07-30 | crates/chela-providers/src/client.rs | `read_base_url()` returns `Result<String, ApiError>` and validates: `https` required, `http` loopback-only, no embedded userinfo, nothing unparseable. Was `unwrap_or_else(\|_\| DEFAULT_BASE_URL)`. | chela#31 item 4. The bearer credential was attached to whatever host and scheme the variable named, and a silent fall back hid a misconfigured or hostile value. |
| 2026-07-30 | crates/chela-providers/src/error.rs | `ApiError::InvalidBaseUrl(BaseUrlProblem)`. `BaseUrlProblem` carries **no value**, like `EnvVarProblem`. | The rejected URL is the one place a credential hides in plain sight (`https://user:pass@host`), and an error message is an output channel. |
| 2026-07-30 | crates/chela-providers/src/login.rs | `LoginError::Config(String)`. | `run_login` reaches `read_base_url`; a rejected endpoint is not an exchange failure and must not be reported as one. |
| 2026-07-30 | Cargo.toml, crates/chela-providers/Cargo.toml | Direct dependency on `url = "2"`. | Same call as `libc`: `url 2.5.8` is already in `Cargo.lock` via `reqwest`, so the direct edge adds no crate to the graph. It buys correct userinfo and IPv6-literal handling that hand-rolled parsing gets wrong. |

### OPEN RESIDUAL — `bash` can still read the credential store on the default path

**This is not mitigated, and it is not defence in depth. It is unclosed.**

The sandbox default is `enabled: false` (sanctioned: bench isolation is the external `bwrap`
wrapper — PROJECT.md, and the `sandbox.rs` module doc on nested isolation layers). With that
default a `bash` child runs as **the same UID as the harness**, so the `0600` credential store
under `$CHELA_HOME` is readable by it, and its output goes to stream-json stdout. The
confinement added above is real only on the `enabled: true` path.

The default was deliberately not flipped here: that is a design decision belonging to
นุด/PSak, not something to slip into a residuals PR. Tracked as chela#73, which poses
the actual question — whether v1 flips the default, or whether the credential store stops
being same-UID-readable at all (a broker or keyring process, after which no filesystem
confinement is needed to protect it).

**Ruling (chela#73, 2026-08-01):** option 1 (flip the default) is rejected — it re-creates
the nested-isolation tension with the external `bwrap` wrapper the `enabled: false` default
exists to avoid. Option 2 (broker/keyring) is the direction for v1, filed as chela#101 and
coupled with chela#24 (v1 policy engine). It is epic-sized and out of scope for the batch
that added this note. `bash::tests::default_unconfined_bash_can_read_the_credential_store`
(`crates/chela-tools/src/bash.rs`) pins the exposure described above as a known, deliberate,
CI-verified fact rather than an assumption.

Said precisely, because an earlier version of this note overclaimed it (caught in review):
the test's fixture is entirely self-contained under a temp directory and never touches
`chela-providers::oauth` or the real `$CHELA_HOME`, so it reacts ONLY to `enabled`'s
default itself flipping to `true` — the rejected option 1 — not to chela#101 landing.
A credential broker changes how the real store is protected; it has no effect on this
test's synthetic fixture. Closing #73/#101 means deliberately deleting this test (its own
doc comment says so), not waiting for it to go red on its own.

Because item 1 lands partial, issue #31's own checkbox for it stays unchecked and #31 stays
open.

### Residual — confinement is unavailable where the host forbids user namespaces

`filesystem_active` reports `false` with a `fallback_reason` naming the probe failure, so the
status does not overclaim. But on such a host, requesting confinement gets none. The probe is
a runtime attempt rather than an OS check, so this cannot go stale silently; the end-to-end
test prints a named `SKIPPED` line, and `CHELA_REQUIRE_CONFINEMENT=1` turns that skip into a
failure for hosts that are supposed to support it.

### Two defects found in this PR's own tests, by falsifying them

Recorded because both were green-for-the-wrong-reason, which is the failure mode this repo
keeps re-finding:

1. **The end-to-end confinement test passed with `pivot_root` removed.** It asserted only
   "the secret was unreadable" and "the command failed" — both satisfied when the prelude
   aborts and the command never runs. It now requires the child to print a marker, to report
   the workspace at its original absolute path, and to fail to read the secret. Removing
   `pivot_root` now goes red on the secret being readable.
2. **The capability probe used the production prelude, so breaking the prelude disabled the
   test that guards it.** Every confinement test skipped while reporting `ok`.
   `CONFINEMENT_PROBE_SCRIPT` is now deliberately separate from `CONFINEMENT_PRELUDE`. The
   duplication is the price of a gate that cannot be switched off by the bug it exists to
   catch.

### The pinned LOC numbers moved, and were re-pinned in the same commit

Per the workflow `ci/test-loc-gate.sh` documents. Every line is from this commit's own tests —
no pre-existing drift is absorbed here (#70 cleared that before this branch rebased onto it):

| crate | file | test LOC | production |
|---|---|---|---|
| chela-tools | sandbox.rs | 58 → 756 | 198 → 741 |
| chela-tools | bash.rs | 125 → 389 | 280 → 627 |
| chela-tools | lib.rs | unchanged | 615 → 629 |
| chela-providers | client.rs | 626 → 739 | 599 → 650 |
| chela-providers | error.rs | unchanged | 243 → 290 |
| chela-providers | login.rs | unchanged | 446 → 452 |
| **chela-tools** | **total** | **625 → 1587** | **1550 → 2454** |
| **chela-providers** | **total** | **1685 → 1798** | **2900 → 3004** |

### chela#31 review round 1 — six defects in the fix itself (2026-07-30)

The multi-agent review of PR #74 found six real defects **in the confinement work**, two of
them in code that had already been falsification-tested. Recorded in full because the pattern
is the point: a control that is verified only where it is easy to verify is not verified.

| Severity | Defect | Fix |
|---|---|---|
| **Destructive** | An `allowed_mounts` entry beginning with `../` escaped the sandbox and **truncated a host file**. The prelude created the mount target with `mkdir -p` / `: >` on `"$newroot$extra"` *before* `pivot_root` — i.e. on the real filesystem. Demonstrated in review: a 0600 credential store went from 17 bytes to 0, silently, `exit=0`, and the command then ran normally. The prelude's own doc comment claimed at the time that "nothing here touches the real filesystem". | `validate_allowed_mount` rejects non-absolute paths, any `..`, and control characters in Rust; the prelude repeats the check next to the `mkdir` it protects. Invalid entries are **not** filtered out — they are passed through so the prelude refuses and `set -eu` stops the command, because silently dropping a requested mount is the item-2 defect wearing a different hat. Regression: `a_traversing_allowed_mount_cannot_touch_a_file_outside_the_sandbox`. **Round 2 showed this fix was incomplete** — it closed the `..` spelling, not the class; see the round-2 section. |
| **High** | `mount --rbind` + a single `mount -o remount,bind,ro` marks only the **top** mount read-only. Submounts stayed writable and wrote **through to the real host file**. Not reproducible on this bare-metal host, which has no submounts under the bound directories — but every container bind-mounts `/etc/resolv.conf`, `/etc/hosts` and `/etc/hostname` individually. The claim held exactly where it was easy to test and failed where it mattered. | `remount_recursive_ro` walks `/proc/self/mountinfo` and remounts every mount under the target, deepest first. Verified both ways in a scratch namespace. **Round 2 found two gaps in this fix** — an unescaped mountinfo prefix and no automated regression test; see the round-2 section. |
| Medium | `for extra in $mounts` was an unquoted expansion of a `:`-joined string, so one entry could glob into many mounts, and a path legitimately containing `:` was split in half. | Mounts are now one `argv` entry each and the loop is `for extra in "$@"`; the script runs under `set -euf`. |
| Medium | `run_capped` returned early on a pipe-read error or a failed `start_kill`, skipping `child.wait()`. Since `execute_bash` builds a single-shot current-thread runtime that is dropped when `block_on` returns, no reaper survives — a tool call could return having orphaned a running child. | The capture loop moved into `capture_streams`; `run_capped` now reaps unconditionally between the capture and any error propagation. |
| Medium | The timeout path **discarded all output captured before the deadline**. Harmless upstream, where `output()` had nothing buffered to lose; not harmless here, where the loop has been accumulating. It is also the more common bound for a real command to hit. Applying "a silent truncation is a silent failure" to the byte cap but not to the timeout was inconsistent. | Partial output is returned, with `output_truncated: true` and an explicit stderr note. Regression: `a_timeout_returns_the_output_produced_before_it_fired`. |
| Low | `restricts_filesystem()` — the oracle item 2 uses to pin `filesystem_active` against the built command — matched the marker **anywhere** in argv, so `bash {"command":"chela-sandbox-confine"}` made an unconfined argv claim confinement. | Checks the marker's position as `sh -c <script> $0`, not its membership. |

Two further gaps, both about the fix being unverifiable rather than wrong:

- `probe_confinement` had no timeout, in the security check added by the issue whose item 3 is
  "no default timeout". A wedged `unshare` would hang the harness on its first tool call.
  Bounded at 20 s by `wait_bounded`, which also always reaps.
- Nothing pinned a **lower** bound on `DEFAULT_TIMEOUT_MS`: shrinking it from 120 000 to 1 left
  the whole fast suite green. `the_default_timeout_does_not_interrupt_an_ordinary_command`
  closes that.

`prepare_sandbox_dirs` no longer discards `create_dir_all` errors — `harden_env!` points
`HOME` and `TMPDIR` at those directories unconditionally, so a silent failure handed the child
an environment naming paths that do not exist. `BashCommandInput` gained
`#[serde(deny_unknown_fields)]`, which makes the `additionalProperties: false` the tool spec
advertises actually true rather than a claim the deserialiser did not enforce.

**CI declares a confinement expectation.** A capability-gated test that skips reports `ok`,
and cargo captures a passing test's stdout, so the loud `SKIPPED` line was invisible on the
runner — and the confinement tests were in fact stepping over themselves on every CI run
with no signal. The first attempt at a fix set `CHELA_REQUIRE_CONFINEMENT=1` in CI, which
turns a skip into a failure; the runner then proved it cannot create user namespaces at all,
so that setting only painted CI red. What shipped instead is
`CHELA_EXPECT_CONFINEMENT=unavailable`, which pins the capability and fails if it ever
changes. See "CI does not prove item 1" below for the measurement and the consequences.

### Residuals from the same review — open, not closed

- **Requesting confinement on a host that cannot provide it still runs the command, unconfined.**
  `filesystem_active` is `false` and `fallback_reason` says why, so nothing is *claimed* that is
  not enforced — but nothing refuses either. A strict mode that fails the call instead is a
  behaviour change beyond this issue; raised with the orchestrator.
- **Per-request sandbox overrides can widen the sandbox.** `filesystemMode` and `allowedMounts`
  arrive in the tool input, are absent from the advertised spec, and this PR is what made them
  operative. A model that emits `allowedMounts` can mount a directory the operator never
  configured. `deny_unknown_fields` makes the advertised schema honest, but the fields are
  genuine struct members, so it does not close this. The fix is to source them from
  `SandboxConfig` only, or to let a request narrow but never widen — a design change, raised
  with the orchestrator rather than taken unilaterally.
- **A workspace that is an ancestor of `$CHELA_HOME` re-imports the credential store** through
  the workspace bind, while the status still reports confinement. Not attacker-triggered — it
  needs chela launched with `cwd` at `$HOME` or `/` — but the central claim is false in that
  configuration.
- **The host `/dev` is rbind'ed wholesale**, so host device nodes are visible in the sandbox.
  `/dev/mem` and `/dev/kmsg` are DAC-blocked for the unmapped real uid, and `/dev/shm` now gets
  a private tmpfs, but the exposure is wider than a minimal `/dev` would be.

### CI does not prove item 1 — measured, stated, and pinned (2026-07-30)

GitHub's `ubuntu-latest` **cannot create unprivileged user namespaces**:
`unshare: write failed /proc/self/uid_map: Operation not permitted`, observed directly in
run `30515295123`. The plan flagged this as a risk; it is now a measured fact, not a risk.

Consequences, stated plainly rather than left implicit:

- The two end-to-end confinement tests (`confined_child_cannot_read_outside_the_workspace`,
  `a_traversing_allowed_mount_cannot_touch_a_file_outside_the_sandbox`) **do not run in CI**.
  On the first CI run of this work they skipped and the job went green, because a skipping
  test reports `ok` and `cargo test` captures a passing test's stdout.
- **The evidence that item 1 works is therefore local, not CI.** The PR body records the
  commands and their output; `CHELA_REQUIRE_CONFINEMENT=1` forbids the skip and is how those
  runs are known to have executed rather than stepped over.
- What CI *does* enforce is everything that needs no namespace: the `filesystem_active`
  coupling from both directions, the argv shape, traversal rejection in Rust, the timeout and
  output-cap behaviour, and the base-URL rules.

`CHELA_EXPECT_CONFINEMENT=unavailable` on the CI test step pins the capability itself, so the
gap cannot quietly change shape: `the_confinement_capability_of_this_host_is_declared` fails
if the runner ever gains user namespaces, and the fix at that point is to switch CI to
`CHELA_REQUIRE_CONFINEMENT=1` and collect the coverage that is missing today. Forcing CI red
now would prove nothing and block every merge; hiding the gap is what the first run did.

### chela#31 review round 2 — the first fixes closed spellings, not classes (2026-07-30)

Round 2 re-attacked the round-1 fixes rather than reading them. Two of the six were still
bypassable: the patches had closed the exact input round 1 used, not the defect behind it.
That is the finding worth keeping — "fixed, with a regression test that passes" was not
enough twice in a row on the same function.

| Severity | Defect | Fix |
|---|---|---|
| **Destructive (again)** | The allow-list `mkdir -p` / `: >` **follow symlinks**, and they run on the real filesystem before `pivot_root`. Round 1 blocked `..`; a **symlink** planted in the workspace on an earlier unconfined call reached exactly as far, with no `..` anywhere. Demonstrated end-to-end through the public `execute_bash` API: a host file truncated to zero bytes, `exit=0`, command ran normally, `filesystem_active: true`. | Ordering. The allow-list loop now runs **before** the workspace is bound into the new root, so every component of `"$newroot$extra"` is fresh tmpfs or a read-only system bind — nothing attacker-writable is a path component. Regression: `a_symlinked_allowed_mount_cannot_truncate_a_file_outside_the_sandbox`, falsified by moving the loop back below the bind. |
| **High** | `remount_recursive_ro` compared a raw prefix against `/proc/self/mountinfo`, which **escapes** space, tab, newline and backslash as `\040 \011 \012 \134`. A workspace path containing any of them matched nothing — so *no* submount was made read-only, for all six system directories at once, while the top-level remount still succeeded and nothing looked wrong. `awk -v` also re-processes backslashes in the value. | The prefix is escaped the same way before comparing and passed through `ENVIRON` rather than `awk -v`. A newline in the target is refused outright rather than escaped, so that case fails closed. |
| **High** | The model could widen its own sandbox: `allowedMounts` arrives in the tool input and was fed straight into the request. Review mounted the credential directory and read the OAuth store out of a sandbox reporting `filesystem_active: true` — item 1 defeated on the `enabled: true` path, the one this issue claims to enforce. | Mounts come from operator config only; the request's `allowedMounts` is ignored. Regression: `a_tool_request_cannot_add_allowed_mounts`. |
| **High** | The recursive-read-only fix had **no automated regression test**. Reverting it left the entire suite green — the repo's "shown red by a perturbation" bar met once, at the moment of writing, and not afterwards. | `RECURSIVE_RO_HELPER` is its own const so it can be run standalone; `remount_recursive_ro_covers_submounts` plants a real submount in a scratch namespace and asserts the host file is unchanged. Falsified by restoring the non-recursive remount. |
| **High** | Rust validated the **raw** `allowed_mounts` while the launcher bound the **normalized** ones, so a relative entry was reported `rejected` in `fallback_reason` and then silently turned into `<cwd>/<entry>` and mounted. The two layers disagreed while a comment claimed they could not. Control characters and empty entries diverged the same way. | Validation moved after normalization; the prelude's `case` now rejects the same set Rust does, including empty and newline. |
| Medium | The confined child keeps `CAP_SYS_ADMIN` over its own mount namespace and could undo every read-only remount — `mount -o remount,bind,rw /etc/hosts` succeeded and wrote through to the host file. | The command re-execs through a nested user+mount namespace, which marks the inherited mounts `MNT_LOCKED`; the same remount then returns `EPERM`. Verified in a scratch namespace. |
| Medium | `capture_streams` discarded everything already captured when a pipe read failed — the same silent truncation the timeout path had just been fixed for. | The bytes are returned with an explicit note; `CappedRun.notes` carries it to the caller's stderr. |
| Medium | `wait_bounded` never drained the probe's stderr on the timeout or error branches, so a probe that wrote a real diagnostic and then hung was reported as a bare timeout. | Drained on every branch. |
| Medium | `prepare_sandbox_dirs` reported `create_dir_all` failures only to the harness's own stderr, which the model driving the tool never sees. | Missing `.sandbox-home` / `.sandbox-tmp` now produce a note in the tool result. |
| Medium | Nothing verified that CI actually sets a confinement expectation; deleting the `env:` block would silently restore the invisible skip. | `ci_declares_a_confinement_expectation` reads `.github/workflows/ci.yml` and requires the env **key**. Its first version matched the variable name anywhere in the file and so passed against a deleted block — the surrounding comment still mentioned it. Same green-for-the-wrong-reason class, caught by falsifying it. |
| Low | A reap failure in `run_capped` discarded successfully captured output, and was itself lost when the capture also failed. | Output is returned with a note; the reap error is reported either way. |

**Stale claim corrected.** The round-1 section said "CI now sets `CHELA_REQUIRE_CONFINEMENT=1`",
which was true of the commit that wrote it and false by the time it was read — the next commit
replaced that with `CHELA_EXPECT_CONFINEMENT=unavailable` after CI proved the runner has no
user namespaces. Corrected in place. It is worth naming plainly: this file's whole purpose is
that claims do not outrun delivery, and a stale one survived inside the section describing a
fix for stale claims.

### Residuals still open after round 2

- Requesting confinement on a host that cannot provide it still runs the command unconfined.
  `filesystem_active` is `false` with a `fallback_reason`, so nothing is claimed — but nothing
  refuses. A strict mode is a behaviour change beyond this issue.
- `BashCommandInput` accepts four fields the advertised tool spec does not list
  (`namespaceRestrictions`, `isolateNetwork`, `filesystemMode`, `allowedMounts`).
  `deny_unknown_fields` makes the struct's own boundary real but does not reconcile it with
  the spec. The one that could widen the sandbox is now ignored; closing the rest means
  advertising or dropping the fields, which is a tool-surface decision.
- A workspace that is an ancestor of `$CHELA_HOME` re-imports the credential store through the
  workspace bind while the status reports confinement.
- The host `/dev` is rbind'ed wholesale; `/dev/shm` is private but the device table is not
  minimal.

### chela#31 review round 3 — a third symlink, and two fixes that were never pinned (2026-07-30)

Round 3 attacked the round-2 fixes the same way round 2 attacked round 1's, and found a
third route to the same destination. The pattern across all three rounds is now the finding
worth keeping: **every escape in this file has been a symlink, and every "verified by hand"
fix has been the one that regressed.**

| Severity | Defect | Fix |
|---|---|---|
| **High** | `$newroot` is the literal string `<workspace>/.sandbox-root`, and `/proc/self/mountinfo` reports the **canonical** path. Replacing `.sandbox-root` with a symlink — which the agent can do, since it is inside the workspace — made the two differ, so `remount_recursive_ro`'s prefix matched nothing and every submount stayed read-write while the top-level remount still succeeded. Review wrote to the host's `/etc/hosts` through it, exit 0, with `filesystem_active: true`. The round-1 defect resurrected through a new trigger. | `remount_recursive_ro` canonicalises its target (`target=$(cd "$1" && pwd -P)`), and the prelude canonicalises `$newroot` before mounting the tmpfs. Regression: `a_symlinked_target_does_not_disable_the_recursive_remount`, at the helper level — an earlier version of that test went through `build_linux_sandbox_command` and passed with the fix removed, because `/etc` has no submounts on this host and the top-level remount alone was enough. |
| **High** | The nested-`unshare` re-exec — the round-2 fix stopping the child undoing its own confinement — shipped **with no test**. Reverting it left all 56 tests green. Round 2 had named exactly this defect for round 1's recursive-ro fix, and then repeated it in the same commit. | `the_confined_child_cannot_remount_its_own_jail_read_write`. |
| **High** | The capability probe never exercised the nested `unshare` the prelude now requires. A host permitting one namespace level but not two would report `filesystem_active: true` and then fail every single command — item 2's defect one probe-completeness level down. | `CONFINEMENT_PROBE_SCRIPT` attempts the nested namespace, before `pivot_root` (nothing is executable in the probe's bare-tmpfs root afterwards — the same reason it does not run `umount`). |
| **High** | A killed command was not actually dead. `unshare --fork --pid` makes the real command init of a new PID namespace, so signalling the direct child left `sleep infinity` running forever while the call returned `timed_out: true` — the hang item 3 exists to close, moved one process along. | The child is spawned in its own process group and the deadline/cap kill the group. Regression: `a_timed_out_sandboxed_command_leaves_nothing_running`, falsified by reverting to the single-pid kill (an orphan pid survived). |
| Medium | `truncated` covered both the byte cap and a pipe read error, and `execute_bash_async` labelled both `output_limit` — telling a caller that a transient I/O failure was "your command produced too much output". `return_code_interpretation` is the field automation keys on. | An `Incomplete` enum replaces the bool: `output_limit` and `output_read_error` are now distinct. |
| Medium | A reap failure collapsed `status` to `None`, which `return_code_interpretation` renders identically to a clean exit 0 — "a short result that reads as complete", one field over. | `reap_failed` carries its own interpretation value. |
| Medium | `mount --rbind /dev` brought in the host's `/dev/mqueue`: writable, host-shared, outside the workspace, and a channel across the `--ipc` boundary. | Masked with a private tmpfs, like `/dev/shm`. |
| Low | `remount_recursive_ro` escaped the prefix for comparison but fed the still-**escaped** `mountinfo` path back to `mount`, so any submount with a space in its path killed the whole call with "mount point does not exist". | The path is unescaped before use; a submount path containing a newline fails closed rather than being mangled. |
| Low | A reap failure alongside a capture failure was printed to the harness's own stderr and never reached the caller. | **This row was false when written** — the edit never reached the file (a shell aborted before it applied) and round 4 caught the claim, not the code. Actually fixed in round 4; see below. |

**A test of mine was green for the wrong reason for the third time**, and again only
falsification found it: `a_symlinked_sandbox_root_does_not_disable_the_read_only_remounts`
drove the real launcher and passed with the canonicalisation removed, because the defect
needs a planted submount and `/etc` has none here. Replaced with the helper-level test above.
Three for three: the `$(printf '\n')` pattern that matched everything, the `contains()` that
matched a comment, and now a test whose scenario could not reach the defect. Perturbation is
the only thing that has caught any of them.

### Residuals after round 3

Unchanged from round 2, plus:

- The allow-list ordering argument has a host-dependent edge: an **absolute** symlink inside
  the read-only system binds still resolves against the real root, because `pivot_root` has
  not happened when the targets are created. It needs an operator-configured mount pointing
  through such a symlink, and `allowed_mounts` cannot be set from tool input, so it is
  documented in the prelude doc rather than closed.
- The host `/dev` is still rbind'ed wholesale. `/dev/shm` and `/dev/mqueue` are masked; the
  device table is not minimal.

### chela#31 review round 4 — a fourth symlink-family escape, and a false entry in this file (2026-07-30)

| Severity | Defect | Fix |
|---|---|---|
| **High** | The `/dev` rbind brought in the host's **`/dev/pts`**, and `--map-root-user` maps the harness uid to root inside the namespace — so the confined child *owns* every pty that uid holds, and mode `crw--w----` lets it write to them. Review wrote escape sequences onto the operator's other terminals from inside the sandbox. Exactly the shared-writable-outside-the-workspace class that `/dev/shm` (round 2) and `/dev/mqueue` (round 3) were masked for, one node over — the third time the same family has been closed one member at a time. | A private `devpts` instance (`newinstance,ptmxmode=0666,mode=0620`) with `/dev/ptmx` bound to it. Verified: inside the sandbox `/dev/pts` contains only `ptmx`, and none of the host's ptys. |
| **Critical (this file)** | The round-3 row above claimed a reap-failure fix that **was never applied** — the shell that was to make the edit aborted first, the claim shipped anyway, and two reviewers independently caught the file lying about its own contents. | The fix is now really applied: a reap failure alongside a capture failure is folded into the returned `io::Error`. The round-3 row is corrected in place rather than quietly rewritten. |
| **High** | `a_timed_out_sandboxed_command_leaves_nothing_running` — the only regression test for the round-3 orphan fix — **failed open**. `Command::new("pgrep").output().map(..).unwrap_or_default()` collapses a spawn failure to `""`, and `"".is_empty()` passes, so a missing or broken `pgrep` made the test report `ok` having verified nothing. | The oracle must now prove it ran: `.expect(..)` on the spawn, and an assertion that `pgrep`'s exit code is 0 or 1 (1 being "no matches", the success case). |
| **High** | `reap_failed` had no coverage and contradicted its neighbours: deleting its `return_code_interpretation` arm left the suite green, and even when it fired, `interrupted: false` and `outputTruncated: false` said the run completed normally. | The interpretation is extracted into `interpret_return_code` and unit-tested across every outcome; `interrupted` now includes `reap_failed`. |
| Medium | The round-3 unescape-before-mount fix had no coverage — reverting it left the suite green, because no test planted a submount whose path needed escaping. | `remount_recursive_ro_covers_submounts` now plants a submount named `a sub`. Falsified: with the fix reverted the test fails on `mount: …/dst/a\040sub: mount point does not exist`. |
| Low | The `Five things this script gets right` block and the module doc were not updated for round 3's canonicalisation and `/dev/mqueue` mask. | Both added; the module doc now names all three masked `/dev` nodes. |

**Four rounds, four escapes, and every one of them a symlink or a `/dev` node.** Worth stating
plainly rather than filing away: this file's defects have not been a series of unrelated
mistakes but two families — *names resolved before `pivot_root` that the agent can redirect*,
and *host-shared writable things the `/dev` rbind carries in*. Closing them one member at a
time is what produced four rounds. A minimal `/dev` built from an explicit node list, and
resolving every path against the new root before use, would close both families rather than
their current members; both are larger than this issue and are recorded as residuals.

**And four green-for-the-wrong-reason guards, all mine, all caught only by perturbation:** a
`$(printf '\n')` pattern that matched every path, a `contains()` that matched a comment, a
test whose scenario could not reach the defect it named, and an oracle that passed when its
own detection tool was missing. Running a test and seeing it pass has been worth nothing here
without also seeing it fail.

### Residuals after round 4

Unchanged from round 3, plus:

- `/dev` is still an rbind of the host's, with `/dev/shm`, `/dev/mqueue` and `/dev/pts`
  masked individually. A minimal `/dev` assembled from an explicit node list would close the
  family instead of its known members.
- `Incomplete::ReadError` has no regression test: forcing a pipe read error needs a seam that
  does not exist yet. The label is unit-tested via `interpret_return_code`; the path that
  produces it is not.

### chela#31 — the landing shape, by ruling (2026-07-30)

Five review rounds. Items 2, 3 and 4 land as built. **Item 1's confinement stays in the tree
and stops claiming to be a control.** Ruled by devlead-claude, accepted by PSak; the executor
raised the scope question with evidence rather than deciding it.

#### Why the claim is withheld

Item 2's defect is *a control that reports itself active while enforcing nothing*. Merging
`filesystem_active: true` on a confinement with two known-open escape families would re-ship
that defect in a better disguise, this time with four rounds of evidence that we knew. An
operator who sets `enabled: true` reads `filesystem_active: true` as "the child cannot reach
outside the workspace". Today that is false.

So `resolve_filesystem_confinement` returns `false` with a `fallback_reason` naming chela#75,
even on a host that can confine and where the prelude runs. Nothing is deleted: the prelude,
the hardening from four rounds, and `restricts_filesystem()` all stay, so chela#75 flips the
claim with a one-line change and the coupling test already in place to keep it honest.
`filesystem_active_is_never_claimed_while_the_escape_families_are_open` pins it; the
perturbation is returning `(true, None)`.

#### The two open families — stated as families, not as six patched instances

A list of six closed escapes reads like completeness. It is not. These are **two classes**,
and closing members one at a time is what produced four review rounds.

**Family A — names resolved before `pivot_root` that the agent can redirect.** The prelude
must create mount targets on the real filesystem before pivoting, and those creates follow
symlinks. Closed members: `../` in an allow-list entry (truncated a 0600 credential store to
zero bytes); a symlink in the workspace as a path component of the same create (same
truncation, no `..`); a symlink at `.sandbox-root` (defeated the mountinfo prefix comparison,
left submounts writable, reached the host's `/etc/hosts`).
*Structural fix (chela#75):* resolve every path against the new root rather than
string-concatenating and validating spellings.

**Family B — host-shared writable objects the `/dev` rbind carries in.** Closed members:
`/dev/shm`, `/dev/mqueue`, `/dev/pts` — the last one letting the child write escape sequences
onto the operator's terminals, because `--map-root-user` makes it the owner of every pty the
harness uid holds.
*Structural fix (chela#75):* build `/dev` from an explicit node list, never an rbind.

**Six closed members do not close two families.** chela#75 carries both structural fixes and
requires a falsifier per family — a planted symlink and a host-shared `/dev` object, each
shown red before its fix — before `filesystem_active` may report `true`.

#### Round 5 findings, all fixed here

- `restricts_filesystem`'s marker-**position** check (round 1) had no test; reverting it to
  the membership check left the suite green. Pinned by
  `the_marker_cannot_be_spoofed_by_the_user_command`.
- The mountinfo **prefix** escaping (round 2) had no test either: round 4's `a sub` fixture
  sits one path segment too deep and exercises the sibling unescape fix. Pinned by
  `a_space_in_the_target_path_does_not_disable_the_recursive_remount`, where the space is in
  the target itself.
- `output_truncated`'s doc said "exceeded the byte cap"; it is true for any incomplete
  capture. Corrected.
- `interpret_return_code` never tested an incomplete capture *together with* a reap failure.
  Both combinations are now pinned and the precedence is documented rather than incidental.

#### Still open, and why they are not in this PR

Everything in the residual lists above stays open, plus: the reap-fold-on-capture-error path
and `Incomplete::ReadError`'s production path have no regression tests, because forcing
either needs a seam that does not exist yet. They are declared here rather than claimed as
covered — which is the distinction round 4 was caught on.

## chela#75 — both escape families closed structurally, claim flipped (2026-08-01)

chela#31's ruling withheld `filesystem_active: true` because six closed escapes were not a
closed family. This closes both families **structurally**, not by patching a seventh
spelling, and flips the claim.

### Family A — every path resolved against the new root, not the real one

`stage_allowed_mount` (pre-`pivot_root`) binds an allow-list entry's real source into a
staging path built from nothing but a counter — never from the requested path, so there is
no attacker-influenced component for a symlink to hide in. `relocate_staged_mounts`
(post-`pivot_root`) creates the entry's real requested path, and moves the staged mount onto
it, only after "/" the kernel resolves against is already the new root. Whatever the
requested path passes through — a workspace symlink, or an absolute symlink already inside
one of the read-only system binds — is followed against that root or fails; there is no
outside left to reach. This closes the residual round 3 recorded and every round left open:
"an absolute symlink inside the read-only system binds still resolves against the real
root, because `pivot_root` has not happened."

**Falsifier, family not instance:**
`a_symlink_reached_through_an_earlier_allowed_mount_cannot_escape_the_new_root` plants the
redirect in a directory that is itself an *earlier allow-list entry in the same request* —
deliberately not the workspace, which the round-2 ordering fix already covers — so the
symlink is reached the same way an absolute symlink inside a real system bind would be,
through the public API, without writing into a real `/etc`. Shown red against the
pre-chela#75 ordering-only prelude (the victim file came back truncated to `[]`, `left ==
right` failing on empty bytes), green with the fix, red again on revert.

### Family B — `/dev` built from an explicit node list, never an rbind

`build_minimal_dev` replaces `mount --rbind /dev` with individual bind mounts of `null`,
`zero`, `full`, `random`, `urandom`, `tty` (skipping any that do not exist), plus the
already-private `/dev/shm`, `/dev/mqueue` and a private `devpts` instance for `/dev/pts`.
An object not on this list is simply absent, including one nobody has found yet — closing
the family the round 2/3/4 fixes closed one member of (`/dev/shm`, `/dev/mqueue`,
`/dev/pts`) at a time.

**Falsifier, family not instance:**
`minimal_dev_excludes_objects_outside_the_explicit_node_list` drives `build_minimal_dev`
standalone against a fabricated stand-in `/dev` containing the six expected nodes plus one
more, named for nothing real (`not-on-the-list`), representing any object an rbind would
carry in that the list does not name. Shown red against `mount --rbind "$devsrc" "$devtgt"`
(the unnamed file crossed straight through, and the shm/mqueue/pts setup this test also
checks for was simply absent), green with the fix, red again on revert.

### `filesystem_active` flips to `true`

`resolve_filesystem_confinement`'s final arm returns `(true, None)` once the host can
confine, instead of withholding the claim. `restricts_filesystem()` — the argv-position
oracle from #74 — is unchanged, so the coupling test
(`couples_filesystem_active_to_the_built_command`) still pins the claim to what the
launcher actually built. Regression:
`filesystem_active_is_claimed_once_the_escape_families_are_closed`, replacing
`filesystem_active_is_never_claimed_while_the_escape_families_are_open`. Shown red by
reintroducing the withholding arm.

### A defect this PR's own review found in itself: `mount --move` after `pivot_root`

The first version of `relocate_staged_mounts` used `mount --move "$stage" "$target"`. Past
`pivot_root`, `/etc` is one of the read-only system binds, and `/etc/mtab` ->
`../proc/self/mounts` is a **relative** symlink — util-linux's
mtab-is-a-symlink-to-`/proc/self/mounts` check compares against the absolute form, misses
the relative one, and `mount` tries to write legacy bookkeeping to a read-only filesystem.
The mount itself succeeded; the CLI still exited non-zero ("filesystem was mounted, but
failed to update userspace mount table"), and `set -e` aborted the whole script **before
the confined command ever ran** — silently, because
`a_symlinked_allowed_mount_cannot_truncate_a_file_outside_the_sandbox` (round 2's
regression) checked only that the victim file survived, which is equally true of a script
that aborted before touching anything and one that ran and was correctly confined. Caught
by writing the new family-A falsifier and watching it fail for the wrong reason, then
noticing the older test would have shipped the same silent gap. Fixed by using
`mount --bind` followed by `umount -l` on the staging mount instead of `--move`, which does
not go through that mtab codepath, and by adding the missing
`output.status.success()` assertion to the round-2 regression test itself.

### CI: the PATH gap, not the runner, was hiding the capability (2026-08-01)

Re-verified independently rather than trusted: CI runs on `[self-hosted, openclaw]` — our
own runner, not GitHub's `ubuntu-latest` the earlier comment named — and the job-level
`PATH` (`.github/workflows/ci.yml`) is
`/home/openclaw/.cargo/bin:/usr/local/bin:/usr/bin:/bin`, which contains neither `/sbin` nor
`/usr/sbin`. `pivot_root` lives at `/usr/sbin/pivot_root`. Reproduced by hand:

    env -i PATH=/home/openclaw/.cargo/bin:/usr/local/bin:/usr/bin:/bin \
        unshare --user --map-root-user --mount --ipc --pid --uts --fork sh -c '...pivot_root...'
    -> sh: pivot_root: not found, exit=127

    env -i PATH=/home/openclaw/.cargo/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin \
        unshare --user --map-root-user --mount --ipc --pid --uts --fork sh -c '...pivot_root...'
    -> CONFINEMENT-WORKS, exit=0

and the sysctls confirm the host itself has always had the capability
(`kernel.unprivileged_userns_clone=1`, `user.max_user_namespaces=71781`,
`kernel.apparmor_restrict_unprivileged_userns=0`). `CHELA_EXPECT_CONFINEMENT=unavailable`
was passing for the wrong reason: not "this runner lacks user namespaces" (its documented
rationale) but "`pivot_root` is not on `PATH`", and the two end-to-end confinement tests
were silently skipping — the exact failure mode
`the_confinement_capability_of_this_host_is_declared` exists to catch, missed because the
skip's *cause* was never the one the test checks for.

**Fix:** `/usr/sbin` added to the CI job's `PATH`; the `cargo test` step switched from
`CHELA_EXPECT_CONFINEMENT=unavailable` to `CHELA_REQUIRE_CONFINEMENT=1`, per the instruction
`the_confinement_capability_of_this_host_is_declared` itself gives once the runner gains the
capability. With the PATH fix, `cargo test --workspace` now runs the confinement tests to
completion in CI rather than skipping them — see the PR body for the run output proving
they executed. CI now provides the coverage the "CI does not prove item 1" section
(chela#31) said was local-only.

### A second `bash.rs` test broke the moment real coverage arrived, and stayed broken for a reason worth keeping

Taking the CI PATH fix's coverage immediately broke
`a_child_that_closes_its_own_pipes_cannot_disarm_the_timeout` in `bash.rs` — a test this PR
does not otherwise touch. Root-caused before changing anything, per the standing rule that a
red needs the same scrutiny as a green: `bash.rs`'s own `input()` test helper enables the
sandbox by default (`WorkspaceOnly`, `dangerously_disable_sandbox: Some(false)`), and until
this PR `filesystem_active` was unconditionally `false`, so every `bash.rs` test using the
default helper had — invisibly — always run **unconfined**, CI PATH bug or not. The moment
`filesystem_active` starts reporting `true` on a host that can confine, this test runs
confined for the first time, and its "which arm of the capture loop fired" assertion no
longer holds.

**Why it differs, confirmed with evidence, not guessed:** `unshare --fork`
(`namespace_flags`, `sandbox.rs`) forks a wrapper process that waits for the confined child
and forwards its exit status. The wrapper inherits its own copy of the harness's
stdout/stderr pipes across that fork and never closes them. So when the child redirects or
closes ITS copies (`exec 1>/dev/null`, `exec 1>&-`), the harness still cannot see EOF until
the WRAPPER also exits — which only happens at the deadline kill. The capture loop's own
deadline arm fires every time under confinement, never the reap arm, regardless of what the
child does with its pipes. Confirmed by printing `output.sandbox_status` in both cases:
`filesystem_active: true` for both, exactly where the assertion diverged from the test's
premise.

Two other explanations were ruled out with evidence, not assumed away: the failing case is
literally `[pipes redirected to /dev/null]`, so the new minimal `/dev` (this PR's own change)
was the first suspect — ruled out because a bind-mounted `/dev/null` routes to the same
character device via the same major:minor as the host's, with identical open/read/EOF
semantics; the divergence is about an EXTRA PROCESS holding a duplicate file descriptor, not
about which `/dev/null` inode is present. A pre-existing bug was also considered and ruled
out: the test's other four assertions (elapsed, `interrupted`, `return_code_interpretation`,
`output_truncated`, "exceeded timeout" in stderr, no reap failure) all still held under
confinement — only the diagnostic "which arm" assertion, which asserts an implementation
detail rather than an observable property, diverged.

**The fix, keyed on mode, not weakened.** Silently keying the assertion off whatever mode
happens to run would have been the same defect as always: this runner always confines, so a
same-shape fix would drop the reap arm from coverage entirely with nothing to say it had
happened. Instead each command now runs twice, once forced confined and once forced
unconfined (`dangerously_disable_sandbox: Some(true)`), with an explicit
`actually_confined == confine` sanity assertion first — so a host that silently fails to
confine the "confined" row is caught rather than passing by accident — and the "which arm"
expectation is `closes_pipes && !confine`. Both arms are proven exercised: the assertion
would have failed had either arm's expected string been absent, and it did not.

### chela#75 review round 1 — the security agent found a real bypass this PR's own falsifiers missed (2026-08-01)

Multi-agent review (code-reviewer, security-reviewer, silent-failure-hunter,
pr-test-analyzer) on PR #99 found four defects, one of them a genuine hole in the
central claim. Every finding below was reproduced by hand before being accepted or
fixed, per this file's own standard.

| Severity | Defect | Fix |
|---|---|---|
| **High (security)** | `stage_allowed_mount`'s SOURCE bind (`mount --rbind "$extra" "$stage"`) still resolves `$extra` against the real root, pre-`pivot_root` — the chela#75 fix closed the TARGET side (creation deferred past `pivot_root`) but never touched the SOURCE. A symlink at (or reached through) an allow-listed path is followed as the mount SOURCE, exposing whatever it points to, read **and write**. Demonstrated: `allowed_mounts = ["<workspace>/pwn"]` where `pwn` is a workspace-planted symlink to a victim file — the confined command `cat`'d the victim's real content and then `printf`'d over it, `exit 0`, with `filesystem_active: true` claimed for the run. This defeats the exact falsifier this PR shipped (`a_symlink_reached_through_an_earlier_allowed_mount_cannot_escape_the_new_root`), which only asserted the victim's *bytes were unchanged* — true of a command that never touched it, not proof the mount was unreachable. | **Narrowed, not fixed**: `resolve_filesystem_confinement` withholds `filesystem_active` specifically for `AllowList` mode (`filesystem_active_is_withheld_for_allow_list_mode`), naming the residual in `fallback_reason`. `WorkspaceOnly` mode is unaffected — it never binds an allow-list mount, so the source-side issue is unreachable there, and its claim (`filesystem_active_is_claimed_once_the_escape_families_are_closed`) stands. Source-side symlink safety (component-wise resolution, e.g. `openat2`/`RESOLVE_NO_SYMLINKS`, or reject-on-canonicalize-mismatch) is real engineering, not a one-line fix, and is filed as chela#100 rather than attempted as a fifth round here. |
| **High (security)** | Family B's explicit `/dev` node list included `tty`. `/dev/tty` is not a fixed device — it is whichever terminal is the OPENING PROCESS's controlling terminal — and the launcher never calls `setsid` (`Command::process_group(0)` in `bash.rs` only detaches the process GROUP for signal delivery, not the SESSION). A confined child opening `/dev/tty` would connect to the harness's own real controlling terminal, letting it write escape sequences to the operator's terminal — the exact `/dev/pts` class chela#31 round 4 closed, one node over. | `tty` dropped from `MINIMAL_DEV_HELPER`'s node list; chela's `bash` tool talks to its child over pipes, it never needed a controlling terminal. `minimal_dev_excludes_objects_outside_the_explicit_node_list` extended to plant a `tty` stand-in in the fabricated source `/dev` and assert it does NOT cross, proving exclusion by design rather than by the test host happening to lack one. |
| Medium | `relocate_staged_mounts`'s file-target branch computed the parent directory as `${target%/*}`, which is the empty string for a top-level absolute file target (e.g. `/vmlinuz` — no `/` left after removing the shortest `/*` suffix). `mkdir -p ""` fails, aborting the whole confined script under `set -euf` before the command ever ran. The pre-chela#75 code never hit this because it always prefixed `$newroot` onto the same expression, which is never empty. | `parent="${target%/*}"; mkdir -p "${parent:-/}"`. Regression: `relocate_staged_mounts_handles_a_root_level_target_without_aborting`, driving `relocate_staged_mounts` standalone (a real top-level host file isn't something a test should create). Falsified by reverting to the bare `mkdir -p "${target%/*}"`. |
| Medium | Staging captured an allow-listed **directory** with `mount --rbind` (recursive), so a submount inside it — the same shape a container gives `/etc/resolv.conf` — came along. `relocate_staged_mounts` moved it to the final path with a plain, non-recursive `mount --bind`, silently dropping the submount: the sandboxed view showed the pre-submount directory instead, with nothing in `fallback_reason` to say so. | `mount --rbind "$stage" "$target"` at relocation too. Regression: `an_allowed_directorys_submount_survives_relocation`, planting a real submount and asserting its content — not the pre-submount content — is what the confined view sees. Falsified by reverting to non-recursive `--bind`. |

**What the reviewers tried and could not break** (recorded because a claim needs a failed
bypass behind it, not just code reading): the TARGET-side fix — no symlink, absolute or
relative, reached a real host path when creating an allow-list mount's requested location;
`/proc/1/root` and `/proc/self/root` both point at the new root post-pivot; `mount --bind` +
`umount -l` leaves no stale `.allow-stage` reference and no race window; the
colon-delimited manifest format cannot be forged by a path containing `:`, a newline, or a
NUL; `build_minimal_dev`'s missing-node skip cannot be used to smuggle in a writable regular
file masquerading as a device, and `mknod` for both block and char devices is blocked inside
the user namespace regardless; the tool-input-cannot-widen-the-sandbox regression
(`a_tool_request_cannot_add_allowed_mounts`) is intact — `allowed_mounts` is operator
config only, so the source-side finding above is not reachable from a tool call today.

### Still open

- **Allow-list mode's SOURCE-side symlink resolution is unclosed** (round 1, above; tracked as chela#100):
  `stage_allowed_mount` resolves `$extra` against the real root, pre-`pivot_root`, so a
  symlink at an allow-listed path is followed as the mount source. `filesystem_active` is
  withheld for `AllowList` mode specifically until this is fixed (component-wise safe
  resolution, e.g. `openat2`/`RESOLVE_NO_SYMLINKS`, or reject-on-canonicalize-mismatch).
  Not reachable from a tool call today (`allowed_mounts` is operator config only), but
  becomes live the day a config loader wires up `SandboxConfig.allowed_mounts` from a file.
- Requesting confinement on a host that cannot provide it still runs the command,
  unconfined; `filesystem_active` is `false` with a `fallback_reason`, but nothing refuses.
  Unchanged from chela#31, a behaviour-change question raised with the orchestrator there.
- A workspace that is an ancestor of `$CHELA_HOME` still re-imports the credential store
  through the workspace bind while the status reports confinement.
- `BashCommandInput` still accepts fields the advertised tool spec does not list; unrelated
  to this issue.
- The `bash` default path (`enabled: false`) is still unconfined; tracked as chela#73,
  pinned by `bash::tests::default_unconfined_bash_can_read_the_credential_store` (which
  detects only `enabled`'s default flipping, not chela#101 landing — see the chela#31
  residual above). Closes when the credential broker/keyring, chela#101, ships.
- `CONFINEMENT_PROBE_SCRIPT` was not extended to exercise `build_minimal_dev` or
  `stage_allowed_mount`/`relocate_staged_mounts` (pr-test-analyzer, round 1): a host that
  passes the cheap tmpfs+`pivot_root`+nested-`unshare` probe but fails at, say,
  `mount -t devpts ... newinstance` would still record `filesystem_active: true` before any
  real command runs, with the first actual invocation aborting mid-script instead. Fails
  closed (the command does not run unconfined), so this is a debuggability gap, not an
  escape — filed rather than fixed here.

### The timeout this PR made disarmable — round 5's security re-run (2026-07-30)

`crates/chela-tools/src/bash.rs` is a governed vendored file (`vendor/MANIFEST.md`, MODIFIED),
so this gets its own dated section.

**Round 5's security agent died on an HTTP 529 mid-review.** The round was reported as "0 open"
on the strength of the other two agents, with the death flagged rather than papered over. The
re-run, ordered by devlead, found this. The value of the flag was the finding; a round counted
clean because a reviewer never finished would have shipped it.

**The defect.** `run_capped` created its deadline INSIDE `capture_streams` and then reaped with a
bare `child.wait().await`. `capture_streams`'s loop is `while stdout_open || stderr_open`, so a
child that closes both pipe write ends and keeps running drives both reads to EOF; the loop exits
**by its own condition** with `timed_out == false`, neither `kill_process_group` site is reached,
and control falls to a wait with no bound at all. The timeout was disarmable by the child, and
closing your own file descriptors is the child's prerogative.

| input | before | after |
|---|---|---|
| `sleep 20`, `timeout: 1000` | 1.00 s, `interrupted=true` | unchanged |
| `exec 1>/dev/null 2>/dev/null; sleep 20`, `timeout: 1000` | **20.01 s, `interrupted=false`, `rci=None`** | 1.00 s, `interrupted=true`, `rci=timeout` |
| `exec 1>&- 2>&-; sleep infinity`, `timeout: 1000` | **never returns** | 1.00 s, `interrupted=true`, `rci=timeout` |

**Two wrong outcomes, and the second is the one this project keeps re-finding.** The wall-clock
bound item 3 exists to add was not applied — and `execute_bash` is called synchronously from
`lib.rs:175` with nothing above it imposing a timeout, so the middle row wedges the tool loop and
the bottom row wedges it permanently. Worse, because `incomplete.is_none() && !timed_out`,
`run_capped` kept the real `ExitStatus`, so a command that ran 20x its stated timeout returned
`interrupted: false`, `outputTruncated: false`, `returnCodeInterpretation: None` — the values
`interpret_return_code` reserves for a clean exit 0. **That is item 2's defect in a third suit: a
control reporting success while enforcing nothing.** Item 2 is why chela#31 exists.

**It was a REGRESSION introduced by this PR, not a pre-existing gap**, which is why it lands here
rather than in a follow-up. The shape it replaced —
`timeout(Duration::from_millis(timeout_ms), command.output())` — fired at the deadline whatever
the pipes were doing. It left an orphan behind, which is the defect this PR legitimately fixes,
but the call returned. Moving the deadline inside the capture loop while leaving `child.wait()`
outside it turned bounded-with-orphan into unbounded-hang. A fix that makes the harness hangable
is worse than the defect it replaced.

**The fix.** One deadline, created in `run_capped` and shared by the capture and the reap.
`capture_streams` takes a `tokio::time::Instant` instead of making its own; `reap_within` bounds
`child.wait()` by that same deadline, kills through the existing `kill_process_group` path when it
expires, and sets `timed_out` so the run reports the truth. This also bounds the BYTE-CAP arm,
which killed and then waited with no bound of its own — one answer to "is this path bounded"
instead of one per arm, which was the question that produced this finding in the first place.

**`REAP_GRACE_MS` is stated, not hidden.** `run_capped` returns within `timeout_ms +
REAP_GRACE_MS`, not within `timeout_ms`. A grace exists because `wait()` on a SIGKILLed child is
not instantaneous and is not guaranteed — a process in uninterruptible sleep does not die until
its I/O completes — and the alternative to bounding it is the hang this change removes. When the
grace expires the run reports `reap_failed` and says a process may still exist. An orphan that is
REPORTED beats a hang; an orphan that is silent is what item 2 is about.

**Falsifiability — three cases, one test, each perturbation actually run.**
`a_child_that_closes_its_own_pipes_cannot_disarm_the_timeout` drives all three rows above. Case 1
is the arm that already worked, pinned so a fix to the other two cannot regress it. The 30 s
harness bound lives in the test rather than in `timeout-minutes` on the job: a test that hangs is
not a red test, it is an outage, and CI would have reported this defect as an infrastructure
problem.

| perturbation | result |
|---|---|
| (a) deadline back inside `capture_streams`, bare `child.wait()` | case 2 red on elapsed at 20.01 s; case 3 red on the harness bound at 30 s |
| (b) drop `capture.timed_out \|= reap.killed_at_deadline` | case 2 red on `interrupted` in 2.03 s |
| (c) drop `kill_process_group` in `reap_within` | **initially GREEN** — see below |

**(c) is the result worth recording.** It was written into the doc comment as a falsifier and it
did not falsify anything: the run still returned inside every bound and still said `interrupted`
/ `timeout`, so every assertion passed while the child was never killed. A named perturbation that
had been reasoned about rather than run. The `could not reap the child` assertion was added to
close it, and (c) now goes red in 4.03 s. This is the fifth time on this PR that a guard was green
for the wrong reason and only perturbation found it — four during the original five rounds, and
this one after them.

**LOC re-pinned in the same commit**, across `loc-budget.toml` and `ci/test-loc-gate.sh`:
chela-tools 2454 → 2555 production, 1587 → 1710 test; total 8350 → 8451 and 5073 → 5196. The +123
test LOC is `a_child_that_closes_its_own_pipes_cannot_disarm_the_timeout` and its
`execute_bash_within` harness; the +101 production is `reap_within`, `REAP_GRACE_MS`, and the
notes on why the deadline is shared.

### chela#42 — the credential newtype, and what it replaces (2026-07-30)

`crates/chela-providers/src/client.rs` is a governed vendored file (`vendor/MANIFEST.md`,
MODIFIED), so this change gets its own dated section. `crates/chela-providers/src/secret.rs` is
written fresh and is recorded in the MANIFEST's written-fresh table; upstream carries credentials
as bare `String`, so there is no vendor source to diverge from.

**What was enforced before, stated exactly.** PR #41 gave `expect_auth_error` and
`assert_credential_eq`, two helpers whose bodies discard a credential payload rather than
rendering it. That is a body-level discard inside two functions, and it is opt-in: nothing
requires a future test to route through them and no gate detects a bypass. The four bypasses
PR #41's security review compiled are listed in the section above; none of them adds a bound
anywhere, so none would look like anything in review.

**What is enforced now.** The credential is `Credential`, a newtype whose only formatting path is
a hand-written `Debug` printing `Credential([REDACTED])`. `AuthSource`'s variants hold it, the
accessors return `Option<&Credential>` instead of `Option<&str>`, and `read_api_key` returns
`Result<Credential, ApiError>`.

| PR #41 bypass | Status now | Proven by |
|---|---|---|
| 1. `result.expect_err("…")` on the `read_api_key` result | still compiles, renders `Credential([REDACTED])` | `client::tests::pattern_1_expect_err_renders_redacted_not_the_credential` |
| 2. a sibling helper taking `T: Display` | does not compile | `secret::tests::credential_implements_none_of_the_traits_that_would_re_open_rendering` — see the correction below, this is NOT proven by the doctest |
| 3. `assert_eq!(result.unwrap(), expected)` | still compiles, renders `[REDACTED]` both sides | `client::tests::pattern_3_assert_eq_renders_redacted_on_both_sides` |
| 4. `expect_auth_error` itself | unchanged — still discards | PR #41's test, kept as written |

**`PartialEq`/`Eq` are implemented on purpose.** Pattern 3 is a leak and the tempting fix is to
make the comparison impossible. Then the next author who needs an equality assertion deletes the
newtype to get it back, and the property goes with it. Keeping the assertion COMPILING and its
output redacted is what survives contact with a future test author.

## WHAT THIS DOES NOT COVER — chela#79

**This PR does not make credential redaction complete in `chela-providers`, and an earlier draft
of this entry implied it did.**

chela#42's issue body asserts that "every other credential-bearing type in `chela-providers`
already does this" and that `read_api_key` "is the one place that opts out of the crate's own
discipline". **PR #77's security review falsified that premise.** `OAuthTokenSet`,
`PkceCodePair`, `OAuthTokenExchangeRequest` and `OAuthRefreshRequest` have hand-written redacted
`Debug` impls AND `pub` bare `String` fields — so they protect the container and not the
contents, which is verbatim the defect `secret.rs` opens by describing.
`assert_eq!(token_set.access_token, x)` is leak pattern 3 reproduced on the type that actually
carries the credential between the store and `AuthSource`. `read_api_key` was never the one place
that opted out; it was the one place anyone had looked.

Worse, `oauth::OAuthTokenSet` derives `Serialize`, and `chela_context::render_tool_output` is
generic over `T: Serialize` and terminates on stdout — **a rendering path with no `Debug` in it
at all**. Everything #42 builds protects against `Debug`, and the scanner below is blind to it
for the same reason.

Ruled to **chela#79** by devlead-claude rather than bolted on here: it needs its own design (a
hand-written `Serialize` for `StoredOAuthCredentials` is a decision about the on-disk format) and
its own falsifiers on the serialization path, and putting a second security mechanism through a
review loop that is measuring the first one is what four rounds of expanding confinement surface
cost on #74.

## Round 1 of review — the check this PR is built on was green for the wrong reason

Three agents. The critical finding was reached independently by two of them, and it is the
sharpest instance yet of this project's recurring defect.

**The whole-crate scanner passed with its field matcher disabled.** Replacing
`credential_field`'s body with `None` — so it can never find anything, in any file — left
`no_credential_field_in_this_crate_is_printable_by_a_derived_debug` reporting **ok**, while the
unit-level positive control went red. It also passed against three *real* leaking structs, each
built as compiling code and confirmed to print a live secret under `{:?}`: a rustfmt-wrapped
`#[derive(\n Debug,\n)]`, a `#[cfg_attr(all(), derive(Debug))]`, and an ordinary
`mod inner { … }`. Two further blind spots came out of the same review: `pub(crate)` fields, and
a doc comment sitting between the derive and the item.

**The cause was not the parser — it was the guard.** The vacuity guards counted files and
`Debug`-deriving items and nothing else, so *they measured a quantity unrelated to the mechanism
under test*: `types.rs` alone contributes ~18 such items, which kept `debug_items >= 10`
satisfied no matter what the field matcher did. A guard that cannot go red when the thing it
guards is removed is not a guard. That sentence generalises past this scanner and is the reason
this paragraph is here rather than in a commit message.

The rewrite joins wrapped attributes before deciding, understands `cfg_attr(…, derive(…))`,
recognises items at any brace depth so nested modules are seen, strips full visibility
qualifiers, and does not let a comment detach an attribute from its item. **The guard is now
tied to the mechanism**: every real file is re-scanned with a known offender appended, and the
scan must find it — which fails if the matcher stops matching, if the parser gives up part way
through that file, or if the file's own content masks the offender.

| perturbation | before | after |
|---|---|---|
| `credential_field` returns `None` unconditionally | green | red, on the first file scanned |
| real leaking struct, rustfmt-wrapped derive, in `client.rs` | green | red |
| real leaking struct, `cfg_attr` derive, nested `mod`, `pub(crate)` field | green | red |

**The `compile_fail` doctests do not enforce anything, and the correction is on the record.**
A `compile_fail` block passes for ANY compilation failure, and rustdoc has no
expected-diagnostic matching on stable — verified directly: a block marked `compile_fail,E0277`
is accepted when its snippet fails with E0599 instead. Round 1 proved the practical version by
putting a typo in the `Display` block and watching it pass. The positive control over `String`
shows the harness works, which is a different claim from "the block above failed for the reason
stated", and the second claim is the one this file originally made. devlead-claude had credited
that control as evidence and struck it.

Enforcement is now
`credential_implements_none_of_the_traits_that_would_re_open_rendering`, an autoref-
specialization probe: the inherent method exists only when its bound holds, so when it does not,
method resolution autorefs and finds the trait default instead. The answer is a runtime bool, so
it can be asserted and made red — adding `impl Display for Credential` or
`impl AsRef<str> for Credential` each turn it red, verified. It covers `Display`,
`AsRef<str>`, `Deref<Target = str>` and `Into<String>`, with `String` as a positive control for
all four (a probe that answered "false" for everything — the failure mode that makes the
assertions vacuous — fails on the control first). The probe must expand at the call site with a
concrete type: a generic `fn probe<T>()` is type-checked once where nothing is known about `T`
and answers "false" for everything, including `String`.

`AsRef<str>` also got its own doctest. It had been riding on the `Deref` block, and deref
coercion does not exercise `AsRef` — so a future `impl AsRef<str> for Credential` would have
left every doctest passing while opening every `S: AsRef<str>` sink to a credential.

**`x-api-key` was not marked sensitive while `Authorization` was — by accident.**
`RequestBuilder` implements `Debug` and prints its headers, and `HeaderValue`'s `Debug` prints
the value verbatim unless `is_sensitive` is set. `bearer_auth` sets it; `header` does not. So one
`dbg!` on a builder printed the API key in cleartext next to a redacted bearer token, which is
worse than neither being marked: the redacted one makes the output look like redaction is
working. `sensitive()` now marks it, and `both_credential_headers_are_marked_sensitive` pins
BOTH — the `Authorization` case because a protection that is incidental to a dependency
regresses silently on a version bump.

**`capture_panic_message` mutated the process-global panic hook with no lock.**
`take_hook`/`set_hook` are not thread-local and this crate's tests run in parallel; two
overlapping windows finishing out of order leave the wrong hook installed, and the case that
matters is the DEFAULT hook being restored inside a still-open window — which would print a real
regression's secret to stderr before that test's assertions ran. The side channel the silencing
exists to close, defeated by the silencing itself. The lock is documented as a precondition
rather than taken inside (the call sites already hold it and `Mutex` is not reentrant), and the
one call site that did not hold it now does. Residual, named: this serialises the sites that
mutate the hook, not unrelated tests that panic during the window — that direction loses a
diagnostic rather than printing a secret.

**The scanner's limits are now stated in its own docs**, because an unstated limit reads as
coverage: named fields only, textual type matching, `Debug` treated as THE rendering path so
`Serialize` is invisible (chela#79), and this crate's `src/` only.

**LOC re-pinned in the same commit**, across `loc-budget.toml` and `ci/test-loc-gate.sh`, and
re-derived from `scripts/loc-gate.sh` on the rebased tree rather than by adding the pre-rebase
delta to the new base: chela-providers 3004 → 3206 production and 1798 → 2466 test; total
8451 → 8653 and 5196 → 5864. The test growth is this change's own tests — the newtype's
behaviour tests, the four trait probes, the scanner's fixtures including the six shapes that
defeated its first version, the two leak-pattern tests with their `SeededCredential` fixture, and
the sensitive-header test. The production growth is `secret.rs`, most of it doc comment.

### chela#42 round 2 — the rewritten guard was still green for the wrong reason (2026-07-30)

Both round-2 agents independently reproduced a hole in the scanner that round 1 had just
rewritten to close exactly this class. That is the second time on this PR, and the fourth
distinct "green for the wrong reason" across #74 and #42 combined.

**The scanner counted braces over raw lines, comments and string literals included.** A single
stray `}` in a TRAILING `//` comment, a doc comment, or a block comment closed the enclosing
item one line early, so a credential field declared after it was never visited. The end-of-file
canary was unaffected — depth had self-corrected by then — so the guard still reported the file
as scanned. Both agents demonstrated it against real crate source with a struct proven to print
a live secret under `{:?}`.

**This repo had already written the lesson down.** `scripts/loc-gate.sh`'s own header says
"nesting block comments, raw-string delimiters, and `'{'` versus `&'a str` all defeat brace
matching done with grep", which is why `loc-count.py` is a real lexer. The scanner did not apply
it. `code_only` is now a line-state lexer that blanks comment text and string/char literal
contents before either brace counting or field matching sees them, with fixtures for the
trailing comment, doc comment, block comment, string literal, char literal `'}'`, raw string,
and the `&'a str` lifetime that must NOT be mistaken for one.

**The trait probes tested `Credential` and not `&Credential`.** `impl Display for &Credential`
and `impl AsRef<str> for &Credential` both COMPILE — std's blanket `impl<T: Display> Display for
&T` only fires when `T` itself is `Display`, so there is no coherence conflict — and round 2
wrote both, proved `format!("{}", &credential)` returned the secret through a generic
`S: AsRef<str>` sink, and watched the probe stay green. The probes now instantiate
`&Credential` and `&&Credential` as well. The reference CONTROLS are pinned as an exact matrix
including false cases (`&String` is not `Deref<Target = str>`; `&&String` is not
`Into<String>`), so a probe that collapsed to a constant fails whichever constant it collapsed
to.

**`sensitive()` implemented the anti-pattern its own comment named.** The comment said "the
fallback that would hide it is exactly the shape this crate keeps removing" and then substituted
a placeholder when `HeaderValue::from_str` rejected the bytes — marked sensitive, so it looked
like a redacted credential. A key with a stray newline went to the API as the literal
`chela-invalid-credential-bytes` and came back a remote 401 with no local diagnostic.
`AuthSource::apply` is now `Result<RequestBuilder, ApiError>` and rejects, like `read_base_url`
does. The error names the HEADER and never the value, for the reason `BaseUrlProblem` carries no
value: reproducing rejected bytes in a message re-opens the leak at the error path.

`Authorization` is now built and marked here rather than through reqwest's `bearer_auth`. Its
protection was incidental to a dependency, and an incidental protection sitting beside an
unmarked `x-api-key` is what made the unmarked one look redacted.

**`capture_panic_message`'s precondition is now checked, not just documented.** Round 2 built a
deterministic two-thread reproduction of the violation. A `try_lock` that SUCCEEDS proves nobody
holds the mutex, so the caller does not either. One-sided and stated as such: another thread
holding it also yields `Err`, so a violation can hide behind an unrelated holder — it fails to
catch rather than falsely accusing.

| perturbation | result |
|---|---|
| `code_only` returns the raw line | red on the trailing-comment fixture |
| `impl Display for &Credential` | red — "&Credential must not implement Display" |
| restore the substituting fallback in `sensitive()` | red — "a credential with a newline must not build a request" |
| drop the lock guard at the `secret.rs` call site | red — the precondition assert fires |

**LOC re-pinned in the same commit**: chela-providers 3206 → 3231 production and 2466 → 2738
test; total 8653 → 8678 and 5864 → 6136.

### chela#42 round 3 — the same class, one level deeper (2026-07-30)

Both round-3 agents independently found the same critical, and it is the third instance of one
class on this PR.

**`code_only` tracked block comments with a `bool`, and Rust block comments NEST.**
`/* outer /* inner */ still outer, } */` is one comment — confirmed against `rustc` — and a bool
exits at the first `*/`, one level early. Everything after it is counted as code, so the stray
`}` went back into the brace count and hid the field declared after it, while the end-of-file
canary still passed. Round 2's defect, reopened by a new route.

`scripts/loc-gate.sh`'s header lists "nesting block comments" FIRST among what defeats brace
matching. Round 2 quoted that line in the doc comment of the lexer it was writing, and did not
implement the first item on the list. The comment tracker is now a depth counter, with fixtures
for single-line and multi-line nesting.

**A wrapper around a `Credential` is not covered by the type, and nothing here failed.**
`struct LoggableAuth(Credential)` with a hand-written `Display` calling `expose_secret()`
compiles and renders the real secret. The trait probes only instantiate `Credential` and its
references; the scanner only sees named fields under a derived `Debug`. Both agents wrote it,
ran it, and watched the whole suite stay green.

Documented — and made catchable. Such a wrapper MUST call `expose_secret` to reach the bytes,
the field being private with no second accessor, so
`every_expose_secret_call_site_is_accounted_for` pins the call sites per file. A new one changes
a number and has to be justified in the diff, the same protection `[test_loc_baseline]` uses.
Stated for what it is: a VISIBILITY mechanism, not a prohibition, and it reads this crate only.

**Two self-inflicted faults in that audit test, both caught by it failing rather than by
reasoning.** It first matched its own literal in the matcher and reported one call site too many.
Then it counted the `LoggableAuth` example in this module's header — documentation ABOUT the
hazard read as an instance of it. The needle is now assembled at runtime and counted through the
same lexer the scanner uses, so a mention in a comment or a string is not a call site. Then it
fired a third time, correctly, when a replacement assertion added a real call site during the
`is_empty` removal below — which is the mechanism working.

**`is_empty()` removed.** It had no production caller; only its own unit test used it. An unused
public accessor on a credential type is surface with no user.

| perturbation | result |
|---|---|
| block-comment depth back to a bool | red on the nested-comment fixture |
| add the leaking `LoggableAuth` wrapper | red — the audit list changed |

**LOC re-pinned in the same commit**: chela-providers 3231 → 3244 production and 2738 → 2828
test; total 8678 → 8691 and 6136 → 6226.

### chela#42 round 4 — the audit list was a grep, and the matcher was line-shaped (2026-07-30)

Fourth round, fourth instance of the same class. Both findings were compiled and run, not argued.

**`every_expose_secret_call_site_is_accounted_for` matched the literal `.expose_secret()`.**
Three ordinary shapes do not contain that substring and were invisible to it:
`Credential::expose_secret(c)` (UFCS, no leading dot), `let f = Credential::expose_secret;`
(a function pointer, no call parens at all), and an ordinary `c.expose_secret()` in
**`chela-tools`** — which the walk never opened, because it read this crate's `src/` only while
`Credential` is `pub`-exported. The audit introduced in round 3 to catch the wrapper class could
be bypassed by writing the same call three slightly different ways.

It now counts USES of the name — reached through `.` or `::`, and not a prefix of a longer
identifier — across every crate in the workspace, keyed by path under `crates/` rather than by
bare file name, since every crate has a `lib.rs` and two of them would land as indistinguishable
rows. `the_use_counter_sees_every_call_shape_and_no_definition` is the counter's own positive
control: it pins that the three defeat shapes count, and that the `pub fn` definition and a name
like `expose_secret_returns_the_value` do not — so the pin measures call sites and not how
things happen to be named.

**The field matcher was line-shaped, and two ordinary layouts hid a real leak.**
`struct Session { api_key: String }` on one line set the item's depth on the same line whose
braces had not been counted yet, so `depth > open_at` was never true and the field was never
inspected. And `id: u32, api_key: String,` packed onto one line read as a single field named
`id`, because the split takes the FIRST colon. Both print a live secret under `{:?}`.

Fixed by re-flowing the code before the state machine sees it: every brace and every top-level
comma starts its own line, so both shapes become the multi-line form already handled. Attribute
lines pass through untouched — splitting their commas would tear `#[derive(Debug, Clone)]` in
half. The item now opens at its BRACE rather than at its header, because after re-flowing the
header line contributes no braces and would otherwise close the item in the iteration that
opened it. Fixtures added for the one-line struct, packed fields, both together, a generic type
whose parameters contain a comma, and a tuple struct followed by a braced item — the last
because a pending open must lapse rather than latch onto the next brace it sees.

**The file walk is recursive**, and reaches every crate. `read_dir` does not recurse; no crate
has a subdirectory under `src/` today, so nothing was missed — but `scripts/loc-gate.sh` uses
`find -L` and would have counted a file the credential gates could not see. A gate whose reach
silently differs from the budget gate's is the same shape as everything else in this section.

| perturbation | result |
|---|---|
| `Credential::expose_secret(c)` added to `client.rs` | red — client.rs 2 → 3 |
| `let f = Credential::expose_secret;` in `client.rs` | red — client.rs 2 → 3 |
| `c.expose_secret()` added to `chela-tools/src/lib.rs` | red — a new row appears |
| leaking file planted in `src/nested/` (scratch copy) | red — the nested file is scanned |

**LOC re-pinned in the same commit**: chela-providers 3244 production unchanged and 2828 → 3014
test; total 8691 unchanged and 6226 → 6412.

### chela#42 round 5 — the scanner stops claiming to be a gate (2026-07-30)

Round 5 returned four findings and, at my request, a convergence judgement. The judgement was
that one half of this work had not converged and structurally could not. devlead-claude ruled
**option (B)**: keep the source scan, reframed as a best-effort lint. This section records why,
because the reasoning generalises past this module.

**Round 5's findings, none of them contrived.** A workspace crate outside `crates/` — an
`xtask/`, a `fuzz/` — calling `expose_secret` was permanently invisible to the call-site pin. A
`where` clause on its own line, which is what rustfmt emits for ANY bounded generic struct, made
the field scan miss the credential entirely; likewise a wrapped generic list and an enum with a
`where` clause. A const-generic block default (`struct S<const N: usize = { 1 + 2 }>`) opened the
item on the wrong brace. A dispatch macro — `call_it!(cred, expose_secret)` — was invisible to
the call-site pin from the FIRST invocation.

**The two mechanisms here converged differently, for a structural reason.**

- The **type-level** guarantees are checked by the COMPILER. Private field, hand-written `Debug`,
  one audited accessor, and an autoref probe that goes red when `Display` or `AsRef<str>` is
  added. The oracle is rustc, so there is no grammar left for us to re-derive. Converged in
  round 1 and untouched since.
- The **scan** asked US to be the oracle for "no bare credential field exists anywhere" — a
  negative claim over an open-ended grammar. Every round bought one more spelling. After four
  rounds of hardening its regression table still had no `where`-clause entry.

**The naming was the defect, not the parser.** A test called
`every_expose_secret_call_site_is_accounted_for` asserts completeness it does not have, inside a
change whose entire thesis is that an unstated limit reads as coverage. That is the same defect
as the round-1 vacuity guard, committed by the author, in the fix for it. Both names are gone:
`careless_bare_credential_fields_are_absent` and `known_expose_secret_call_sites_are_pinned`
say what is actually true, and `AUDITED` is now `KNOWN_CALL_SITES`.

devlead-claude's own correction is recorded here too, because the record should carry it: the
brief that asked for "one mechanical check that a future `#[derive(Debug)]` on a credential type
is caught" **asked a hand-rolled lexer to establish a negative claim over an open-ended
grammar**, and that is not achievable. The requirement was reframed, not missed.

**What changed in this commit.**

- The lint's header LEADS with the limit and enumerates all six known-blind shapes: macro
  dispatch (open, unfixable textually), `Serialize` (open, chela#79), tuple fields (open by
  construction), type aliases (open), downstream consumers (open by construction), and the four
  grammar shapes closed here.
- It states where the sound property lives, so the next person reaches for it instead of
  hardening the lexer: compiler-checked for the type, and the POSITIVE, ENUMERABLE claim "every
  credential-bearing field in this crate is typed `Credential`" for the rest — a short list a
  reviewer can read in full, which chela#79 shortens.
- The walk covers the WORKSPACE ROOT rather than `crates/`. This is the one round-5 finding
  worth fixing rather than documenting: it removes a category — where code can live — not one
  more spelling of a declaration.
- The `where` clause, wrapped generic list, enum-with-`where` and const-generic-default shapes
  are fixed, with fixtures. Not required by the ruling; taken because once nothing claims
  completeness, improving a lint is just improving a lint. The treadmill was never the fixes —
  it was pairing each fix with a coverage claim.

| perturbation | result |
|---|---|
| `xtask/` crate outside `crates/` calling `expose_secret` | red — a new row appears |
| `where` clause on its own line | red |
| wrapped generic list, enum with `where`, const-generic default | red |
| macro dispatch `call_it!(cred, expose_secret)` | **still invisible — documented as open, not claimed** |

**LOC re-pinned in the same commit**: chela-providers 3244 → 3261 production and 3014 → 3105
test; total 8691 → 8708 and 6412 → 6503.

**Targeted re-review of the reframe (2026-07-30).** Clean on the reframe itself — no name, doc
line or assertion message left claiming completeness, the `vendor/` exclusion verified correct
(it is not a workspace member and cannot reference chela's `Credential`), no shape previously
caught was lost to the `where`-clause work, and the LOC pins match live gate output exactly.

One finding, and it is about the gap LIST rather than the lint's coverage: the entry claiming
const-generic block defaults CLOSED was true only for a simple expression. A default whose block
carries a statement — `struct S<const N: usize = { let x = 1; x }>` — was still missed, because
`reflow` keeps that block inside the header segment and the pending open was cancelled by the
`;` inside it. Confirmed to pre-date the reframe rather than be introduced by it.

Fixed rather than caveated, so the list stays short and true: `ends_declaration` tests for a `;`
at the OUTER bracket level instead of anywhere in the segment. Perturbation: revert it to
`contains(';')` and the new fixture goes red. An over-claiming gap list is the same defect as a
silent one, pointing the other way, which is why this got fixed at the same standard as the
findings that produced the list.

### chela#79 — `Serialize` was the second rendering path, closed for the four named types (2026-08-01)

`crates/chela-providers/src/oauth.rs` is a governed vendored file (`vendor/MANIFEST.md`,
MODIFIED); `secret.rs` is written fresh (see its entry above). This is the fix the "WHAT THIS
DOES NOT COVER — chela#79" section of the chela#42 entry above named and ruled out of that PR's
scope.

**What was true.** `oauth::OAuthTokenSet`, `PkceCodePair`, `OAuthTokenExchangeRequest` and
`OAuthRefreshRequest` had hand-written redacted `Debug` impls and `pub` bare `String` credential
fields. `OAuthTokenSet` also derived `Serialize`, and `chela_context::render_tool_output<T:
Serialize>` (terminates on stdout via `Event::ToolResult` / stream-json) has no `Debug` anywhere
in it — so every one of those `Debug` impls was irrelevant on that path, and `assert_eq!
(token_set.access_token, x)` was leak pattern 3 on the type that actually carries the credential
between the store and `AuthSource`.

**What is true now.**

- `OAuthTokenSet` no longer derives `Serialize`/`Deserialize` at all (AC1). This is the load-
  bearing change: it turns "a credential-bearing value reaches `render_tool_output`" from a
  lint's blind spot into a compile error, at the same GUARANTEE tier `secret.rs` distinguishes
  from a LINT.
- The six fields the issue named — `OAuthTokenSet::{access_token, refresh_token}`,
  `PkceCodePair::verifier`, `OAuthTokenExchangeRequest::{code, code_verifier}`,
  `OAuthRefreshRequest::refresh_token` — are `Credential`, not `String` (AC2).
- `StoredOAuthCredentials` (private, the on-disk shape) is UNCHANGED: still bare `String`
  fields, still `#[serde(rename_all = "camelCase")]`, still `Serialize`/`Deserialize`. This was
  a decision, not an oversight — a silent on-disk format change would strand every existing
  `chela login`. Proven, not assumed:
  `oauth::tests::stored_oauth_credentials_shape_is_unchanged_by_the_credential_newtype` (AC3)
  parses a fixture written in the pre-#79 shape, round-trips it through `OAuthTokenSet` and
  back, and asserts the re-serialized `Value` equals the original — then repeats the same
  check through the real `load_oauth_credentials`/`save_oauth_credentials` functions, not the
  struct conversion in isolation.
- `From<OAuthTokenSet> for StoredOAuthCredentials` (and the reverse) is the audited boundary
  where a `Credential` becomes, or stops being, the on-disk plaintext — the only place chela#79
  needed one. `OAuthTokenExchangeRequest::form_params` and `OAuthRefreshRequest::form_params`
  are the second boundary, onto the HTTP form body.

**AC4 — proving `render_tool_output` cannot render these types, without a `compile_fail`
doctest.** The chela#42 "round 1" entry above already found and recorded that `compile_fail`
passes for ANY compilation failure on stable Rust — a typo makes it pass, and it was proven
against this exact codebase. `oauth::tests::
oauth_credential_types_cannot_satisfy_render_tool_outputs_serialize_bound` reuses the
TRAIT-ABSENCE PROBE mechanism `secret.rs` already uses for `Display`/`AsRef<str>`/`Deref<str>`/
`Into<String>`, applied to `serde::Serialize` instead: the inherent method exists only when its
bound holds, so absence of the bound autorefs to a trait default instead — a runtime `bool`,
assertable and falsifiable by rustc itself. `render_tool_output`'s entire admission bound is `T:
Serialize`, so proving these four types are not `Serialize` is a direct proof about the sink,
not an indirect one about the field type. `StoredOAuthCredentials` is asserted as a POSITIVE
control in the same test (it must stay `Serialize` — that is the design, not a regression), so
the probe cannot silently collapse to "always false" without the control catching it first.

**AC5 / AC6 — falsifiers shown red against the reverted fix, not merely green on the fixed
tree.** Captured by temporarily `git stash`-ing this change and running three throwaway
integration tests against the pre-fix tree:

| falsifier | pre-fix (RED) | post-fix |
|---|---|---|
| `serde_json::to_string(&token_set)` contains the token | assertion failed — the JSON body with the plaintext token is in the panic message | does not compile — `OAuthTokenSet: Serialize` no longer holds |
| `chela_context::render_tool_output(&token_set)` — the REAL sink (`Event::ToolResult` / stream-json), not `serde_json` directly | same leak, through the actual production code path | does not compile, same reason |
| `assert_eq!(token_set.access_token, "expected-other-value")` | panic renders both sides in plaintext (`left: "sk-ant-oat01-…"`) | does not compile (`Credential` has no `PartialEq<str>`); where a same-type comparison IS made, `Credential`'s `Debug` renders `Credential([REDACTED])` |

The reverted-tree run and its captured panic output are pasted in the PR body rather than
duplicated here — PATCHES.md records what changed and why, not raw command transcripts.

**AC7 — the chela#42 scanner's `KNOWN BLIND SHAPES` item 2 (`Serialize` as a rendering path)
is CLOSED for the four types this issue named, not by teaching the lexer about `Serialize`.**
Extending a hand-rolled textual scanner to also match `derive(Serialize)` would have flagged
`StoredOAuthCredentials` itself as a false positive — it is deliberately `Serialize` over bare
`String` fields, by the AC3 decision above. The honest fix, consistent with this module's own
stated preference ("the sound version of what the lint gropes at is a POSITIVE, ENUMERABLE
claim"), is the sibling guarantee described under AC4: a short, explicit, compiler-checked list
of the types that must NOT be `Serialize`, rather than a wider lexer pass hoping to infer that
list from source text. The scanner's own doc comment and gap list are updated to say so — the
general shape (a NEW type deriving `Serialize` over a bare credential field, elsewhere in this
crate, tomorrow) stays OPEN, named as such rather than left to read as coverage.

**AC10 — `expose_secret` call-site count re-pinned.** `known_expose_secret_call_sites_are_pinned`
went from `client.rs: 2, secret.rs: 1` to `client.rs: 4, oauth.rs: 9, secret.rs: 1`. `client.rs`'s
+2 is `load_saved_oauth_token`, the point this module's OWN pre-#79 `OAuthTokenSet` (`String`
fields, out of chela#79's scope — see the note in that function) is built from the credential
store's `OAuthTokenSet` (`Credential` fields). `oauth.rs`'s 9 are enumerated in the test's own
comment: 6 production (the disk and wire boundaries above, plus one length-only test
inspection) and 3 in the AC3 round-trip test, which has to read a `Credential` back out to
compare it against the plaintext fixture it round-tripped from.

**Round 1 review (multi-agent, PR #90) — two fixes folded in, one finding split out.**

- `OAuthTokenExchangeRequest::form_params` / `OAuthRefreshRequest::form_params` were `pub`
  returning a bare `BTreeMap<&str, String>` — itself `Serialize` AND `Debug` — so an external
  caller could reach `render_tool_output`/`{:?}` through the accessor even though the STRUCT
  fields were correctly `Credential`. Narrowed to `pub(crate)`; both callers are in-crate
  (`client::AnthropicClient::{exchange_oauth_code,refresh_oauth_token}`), so nothing else
  depended on the wider visibility.
- The `SerializeProbe` trait-absence probe initially mirrored only the VALUE-level half of
  `secret.rs`'s pattern, missing the reference-type rows (`&T`/`&&T`) that chela#42 round 2
  proved necessary: `impl Serialize for &OAuthTokenSet` would compile without conflicting with
  serde's blanket `impl<T: Serialize> Serialize for &T`, because `OAuthTokenSet` itself is not
  `Serialize` — the identical coherence gap round 2 found for `Credential`/`Display`. Added,
  mirroring `secret.rs`'s own `&Credential`/`&&Credential` rows, with `&String`/
  `&&String`/`&StoredOAuthCredentials`/`&&StoredOAuthCredentials` as controls.
- **`client::OAuthTokenSet`** (a second, differently-scoped type with the identical name,
  `Deserialize`-only, wire-format) still has bare `String` `access_token`/`refresh_token`, and
  the `pub`, crate-root-exported `resolve_saved_oauth_token` returns it — so
  `render_tool_output(&token.access_token)` compiles today. NOT fixed here: it needs its own
  wire-format decision, the same reasoning #79 was itself split from #42 for. Filed as
  **chela#91**, referenced from `secret.rs`'s module doc rather than left silent.
- A second stale doc line was found and fixed: `secret.rs`'s `scan_source` SCOPE doc comment
  still named `oauth::OAuthTokenSet` and chela#79 as an open example; corrected to the general,
  still-true claim (this scanner does not treat `Serialize` as a rendering path for ANY type,
  not only the ones already named).

**LOC re-pinned in the same commit (twice — once for the base fix, again after the round-1
fixes above)**: chela-providers production 3261 → 3450 (still inside the 4000 budget); total
workspace 8708 → 8897.

Refs #42, #77, #91.

## chela#82 — `gui_available` accounts for macOS and Windows (2026-08-01)

| Date | File | Change | Why |
|---|---|---|---|
| 2026-08-01 | crates/chela-providers/src/login.rs | `gui_available` gains a `Platform` parameter (`MacOs` / `Windows` / `Other`); on `MacOs` and `Windows` it returns `true` unconditionally, and `Other` keeps the original `DISPLAY`/`WAYLAND_DISPLAY` probe unchanged | `DISPLAY`/`WAYLAND_DISPLAY` are X11/Wayland concepts. On native macOS both are normally unset even with a fully working GUI, so the pre-#82 logic reported no display, skipped the browser spawn, and fell straight to printing the authorize URL (carrying `state` and `code_challenge`) to stderr — behaviourally the same leak as printing unconditionally, the option chela#37 rejected. Filed as chela#82 (found in PR #81 round 2, chela#37) |

**Design — platform stays a value, not a `cfg!` read inside the function.** `Platform::current()`
(a thin `cfg!(target_os = ...)` wrapper) is called once, at the `run_login` call site;
`gui_available` itself takes the resulting `Platform` as a parameter, same as it already took
`display`/`wayland` as parameters rather than reading the environment directly. This keeps the
function pure and testable for every platform from any host — no test needs to run ON macOS to
exercise the macOS branch, and there is nothing here to race with another test's
`std::env::set_var` (chela#82 AC3).

**Windows decided explicitly, not by omission.** `open_browser` already carries a dedicated
`cmd /C start` branch for `target_os = "windows"` (i.e. the code already contemplates opening a
browser on Windows), and Windows has no `DISPLAY`/`WAYLAND_DISPLAY` concept either — the same
gap that motivated the macOS fix. Leaving `Platform::Windows` to fall through to the `Other`
arm would have reproduced the exact bug this issue files, just on a second platform, silently.
So `Platform::Windows` is grouped with `Platform::MacOs` in the same match arm: GUI assumed
present, unconditionally (chela#82 AC2).

**`Platform::Other` behaviour is byte-for-byte unchanged.** The `is_set` helper (empty-string
and whitespace-only values treated as absent, the two variables combined with OR not AND) is
untouched; only the calling convention changed, from `gui_available(display, wayland)` to
`gui_available(Platform::Other, display, wayland)`. The five existing tests pinning this
behaviour (`no_display_at_all_means_no_gui`, `an_x11_only_desktop_is_not_headless`,
`a_wayland_only_desktop_is_not_headless`, `empty_but_set_counts_as_unset`,
`whitespace_only_counts_as_unset`) are updated to pass `Platform::Other` explicitly and still
assert the identical outcomes (chela#82 AC5/AC6).

**Falsifier, shown red against the pre-fix 2-arg signature.** `macos_with_no_display_vars_still_has_a_gui`
was added first, calling the *old* `gui_available(None, None)` and asserting `true` — RED,
because the pre-fix function returns `false` for that input:

```
thread 'login::tests::macos_with_no_display_vars_still_has_a_gui' panicked at crates/chela-providers/src/login.rs:837:9:
assertion failed: gui_available(None, None)
```

The signature was then changed to take `Platform`, the test updated to
`gui_available(Platform::MacOs, None, None)`, and it now passes (chela#82 AC4). Two more tests
were added alongside it: `macos_ignores_display_vars_either_way` (the macOS branch does not
consult `DISPLAY`/`WAYLAND_DISPLAY` at all, even when they ARE set) and
`windows_assumes_a_gui_same_as_macos`.

**AC8 — unverified on a real macOS host, stated plainly.** There is no macOS host available in
this environment to verify against. The fix is believed correct from first principles (`open_browser`
already special-cases `target_os = "macos"`, and the `cfg!` split in `Platform::current()` is
the same mechanism, so if `open_browser` correctly detects macOS at compile/run time then so
does this) and is covered by unit tests that exercise the `Platform::MacOs` branch directly
without needing to run on macOS — but no one has run the built binary on a real macOS machine
and confirmed the browser actually opens. Handed over explicitly unverified, same handling as
the CI-unavailable gate on #77/#80/#81. Do not read the test coverage above as a substitute for
that verification.

**LOC re-pinned in the same commit (twice — once for the base fix, again after round-1 review
fixes below)**: chela-providers production 3450 → 3494 (the `Platform` enum, its doc comments,
and the expanded `gui_available`/`open_browser` doc comments sit outside `#[cfg(test)]`, so they
count as production per `loc-budget.toml`'s own counting rule); test LOC 3437 → 3481 (the four
new tests — three from the base fix, one added in round 1 for `Platform::current()` coverage —
plus the reformatted call sites in the five updated `Platform::Other` tests). Total workspace
8897 → 8941. Both inside budget (4000 / 25000); `loc-budget.toml`'s `[test_loc_baseline]` and
`ci/test-loc-gate.sh`'s real-tree assertions updated together.

**Round 1 review (multi-agent, PR #92) — two fixes folded in, one class of finding split out.**

- The PATCHES.md LOC paragraph above originally attributed the `Platform` enum's doc comments
  to the test-LOC delta; they sit outside `#[cfg(test)]` and count as production per
  `loc-budget.toml`'s own rule. Corrected above (comment-analyzer).
- `open_browser`'s doc comment still described the pre-chela#82 invariant ("no
  `DISPLAY`/`WAYLAND_DISPLAY` never reaches this function") as if it still held universally;
  updated to explain the `Platform::MacOs`/`Platform::Windows` case, where that invariant no
  longer applies, and to name the accepted headless-macOS/Windows trade-off explicitly rather
  than leaving it implicit (comment-analyzer; ties into the finding below).
- Added `current_platform_resolves_to_other_on_this_ci_runner`: `Platform::current()` itself —
  the `cfg!`-based selector — had no test coverage; every other test injects a `Platform` value
  directly, by design, so the macOS/Windows arms are testable without that hardware. This
  catches a reordered/typo'd `cfg!` chain on the one platform CI actually runs (self-hosted
  Linux) without claiming anything about what `current()` resolves to elsewhere
  (pr-test-analyzer).
- **Two findings split out, not fixed here:** (1) `open_browser`'s Windows branch
  (`cmd /C start`) and macOS branch (`open`) both hand an unvalidated,
  config-controlled `authorize_url` to a command line without escaping — a real injection
  surface that chela#82 makes practically reachable on Windows for the first time (the branch
  was dead code pre-#82, since `gui_available` never returned `true` there). (2) The
  headless-macOS/Windows spawn-success-not-evidence gap described in the doc-comment update
  above. Both are pre-existing gaps in `open_browser`/config validation, not defects in the
  `Platform` design itself, and — like chela#82 as a whole — cannot be verified against a real
  macOS or Windows host from this environment. Filed as **chela#93**, referenced from
  `open_browser`'s doc comment rather than left silent, following the chela#91 precedent (PR
  #90's review).
- Type-design review flagged that `Platform::current()` and `open_browser`'s own `cfg!` chain
  are two independent, unenforced three-way platform splits in the same file (Medium). Not
  unified here: doing so would mean giving the `pub fn open_browser` a new parameter — a
  breaking change to a re-exported crate API — which is a larger, separate decision than this
  fix warrants. Left as a documented, minor duplication rather than a defect.

Refs #37, #81, #91, #93.

## chela#84 — step-ordering laundering closed for the demonstrated attack (not the wider class): digest + audit share one BLOBS.sha read (2026-08-01)

| Date | File | Change | Why |
|---|---|---|---|
| 2026-08-01 | `.github/workflows/ci.yml` | The "vendor snapshot digest" and "vendor audit" steps merged into one step, "vendor verify" (`shell: bash` pinned explicitly) | Each used to read `vendor/claw-code-f77886a/BLOBS.sha` independently, with nothing enforcing they read the same bytes — a PR could insert ordinary `run:` steps around them that swapped the file in between, so each check validated a different version that was never simultaneously true. Filed as chela#84, out of chela#21's own review (chela#21 closed the narrower *value*-laundering vector: a PR head cannot supply its own `EXPECTED_BLOBS_SHA256`. It never closed, and could not close as scoped, *ordering* laundering) |
| 2026-08-01 | `scripts/vendor-blobs-digest.sh`, `scripts/vendor-audit.sh` | Both honour a new `VENDOR_BLOBS_CONTENT_B64` env var (base64-encoded, NUL-safe by construction — see "round 3 review" below), tested with `${VAR+x}` so set-but-empty is never treated as unset — when set, read `BLOBS.sha`'s *bytes* from it instead of opening the live tracked file at all; unset (every self-test invocation, and any standalone run), behaviour is byte-for-byte unchanged | The merged step reads the live file into this variable exactly once, so both consumers judge the same bytes by construction rather than by convention — see "round 1 review" below for why this has to be content, not a path |
| 2026-08-01 | `ci/test-vendor-ordering-redproof.sh` (new) | Falsifiable proof, wired into `ci.yml` | Reproduces the exact two-`cp` attack from the issue against the pre-fix two-step shape (RED — passes both checks) and against the actual merged step's `run:` text, extracted verbatim from `ci.yml` rather than re-implemented (GREEN — fails under both static choices of `BLOBS.sha` available to an attacker who no longer has a step to swap it between, each rejection checked for the specific reason named, not just a non-zero exit code) |
| 2026-08-01 | `ci/test-claim-drift.sh` | Two fixture anchors (`marker = "      - name: vendor snapshot digest"`) updated to the renamed step's prefix (`"vendor verify"`) | The rename broke this self-test's own fixture-construction step — `AssertionError: fixture anchor moved`. Caught by devlead review before merge, not by CI (this self-test failing IS the correct behaviour of a gate refusing to run on a moved anchor rather than passing vacuously; it is not itself a security gap) |
| 2026-08-01 | `scripts/vendor-blobs-digest.sh` | Removed a false claim that `ci/test-vendor-audit.sh` case 3b "mechanically confirms" the digest step's configuration (variable-not-literal reference, no `continue-on-error`/`if:`, no 64-hex literal anywhere under `.github/workflows/`) | No case 3b exists in `ci/test-vendor-audit.sh` and never has on `main` — confirmed by grep and `git log`. Pre-existing drift from chela#21, inherited unmodified through #83/#88/#89/#90/#92; found during this PR's own security review while this exact paragraph was already being touched for chela#84, so corrected here rather than re-typed forward. The underlying ACCESS claim (no digest literal readable anywhere under `.github/workflows/`) is still true and still stated — only the false attribution of a mechanical check that does not exist was removed. Whether that configuration actually IS mechanically checked somewhere is a chela#21-scoped question, not this PR's |

**Design ruling — candidate 1 (merge into one atomic, single-read step), not candidate 3
(a step-ordering gate).** The issue's own candidate 3 — a heuristic gate asserting nothing
under `vendor/**` is written by any `run:` step but `actions/checkout` — was explicitly
scoped in the issue as defense-in-depth only, not a fix: a sufficiently indirect write
(dynamically constructed paths, an invoked helper script) is not reliably detectable by
static shell analysis. It is not added here; candidate 1 removes the seam the attack needs
rather than trying to police it after the fact, and doing both in one PR would make it harder
to tell which one actually closed the gap this PR claims to close.

**Round 1 review (multi-agent) found the first cut of "single-read" was not actually
single-read.** The first version of this fix merged the two CI steps and pointed both
scripts at a FROZEN COPY — one `cp` of the live `BLOBS.sha` into a fresh file under
`mktemp -d`, both scripts reading that path via `VENDOR_BLOBS_OVERRIDE`. security-reviewer
built a working exploit against it: a PR-authored background process, started in an earlier,
ordinary `run:` step, watches the frozen path via inotify and races a swap into the gap
between `vendor-blobs-digest.sh`'s read and `vendor-audit.sh`'s own, separate, independent
read of the SAME path. Verified end-to-end — the merged step exited 0 with a tampered
vendored file. This repository's self-hosted runners do not tear down background processes
between steps of the same job (`~/ops/scripts/runner-orphan-cleanup.sh` exists BECAUSE they
survive), so the mechanism is real, not theoretical, on how this repo actually runs CI.

The root cause is exactly the load-bearing distinction the issue's own design ruling names:
*"a merged script that internally re-reads the file from disk twice has NOT fixed anything —
it has only moved the window inside the script."* A frozen COPY is still a second,
independently-openable file; nothing about two separate `open()` calls on a fresh path is
different from two separate `open()` calls on the original path, against a same-uid attacker
who can write to either between the two reads. **Fixed by holding the bytes in the CI step's
own shell process (`VENDOR_BLOBS_CONTENT_B64`, an exported variable — base64-encoded since
round 3, see below) instead of a fresh file, and having every consumer — including
`vendor-audit.sh`'s several internal reads of `BLOBS.sha`, not just the top-level digest
check — draw from that one in-memory copy via `<(...)` process substitution or a straight
pipe, never a filesystem path.** There is no second disk read left for a race to land in,
because there is no second disk read. `scripts/vendor-audit.sh`'s `blobs_cat()` helper makes
every one of its five `BLOBS.sha` read sites go through the same single captured copy when
`VENDOR_BLOBS_CONTENT_B64` is set (unset — the default and every existing self-test
invocation — each site reads the real path directly, unchanged).

**Round 1 review, other fixes folded in:**
- Early-exit `grep -q` queries against `blobs_cat`'s output were written as
  `blobs_cat | grep -qF ...` in a first draft — the same SIGPIPE-under-`pipefail` flake this
  file's own top-of-file NOTE already warns about for exactly this shape (`producer | grep
  -q` can report the producer's SIGPIPE as pipeline failure even on a successful early match).
  Rewritten as `grep -qF ... <(blobs_cat)`: a process substitution's exit status is not part
  of the calling pipeline, so it cannot flake the same way (code-reviewer, confirmed against
  the file's own documented failure mode).
- `ci/test-vendor-ordering-redproof.sh`'s embedded Python (extracting the "vendor verify"
  step's `run:` text) had no `ImportError`/`OSError`/`YAMLError` guards, unlike every other
  PyYAML-dependent gate in this repo — a missing dependency or unparseable workflow would
  have surfaced as a raw traceback instead of a named `RED-PROOF SETUP FAIL` (code-reviewer,
  pr-test-analyzer).
- The same file's EXIT trap restored fixtures with unchecked `cp` calls — a failed restore
  (disk full, a race with cleanup) would silently leave a tampered vendored file in the
  tracked tree with no signal at all. Now checked, and named loudly on failure
  (silent-failure-hunter, Critical).
- `run_extracted_step()` discarded all output and treated any non-zero exit as "correctly
  rejected the tamper" — indistinguishable from an unrelated break (a `mktemp` failure, a
  broken `cp`). Output is now captured and checked for the SPECIFIC script's own failure
  text (`BLOBS-DIGEST FAIL` / `vendor copy modified`) on each branch, mirroring the "a guard
  that passes for a reason other than the one it names is worse than a silent one" principle
  `ci/test-vendor-audit.sh`'s own case 3 states explicitly (silent-failure-hunter,
  security-reviewer, pr-test-analyzer — flagged independently by three agents).
- The same file's `git hash-object` call sat inside a `printf` argument's command
  substitution — a failure there would report `printf`'s exit status, not `git
  hash-object`'s, silently writing a blank hash line into the test's own fixture
  (silent-failure-hunter).
- `scripts/vendor-audit.sh`'s runtime-echoed text (printed on every hosted CI run, since
  `$CLAW_REPO` never exists there) dropped the "not the wider class" qualifier every other
  location carefully preserves — the single most-read surface of the five locations stating
  this claim said the wider laundering class was closed, unqualified. Corrected
  (comment-analyzer, High).
- This section's own header stated the claim unqualified ("closed") with the scope note
  fifty lines below it; retitled with the qualifier in the header itself
  (comment-analyzer, Medium).
- The false `ci/test-vendor-audit.sh` case 3b claim (pre-existing chela#21-era drift,
  described in its own table row above).

**Why `scripts/vendor-blobs-digest.sh` and `scripts/vendor-audit.sh` are still called by name
from `ci.yml`, not delegated to a new `scripts/vendor-verify.sh`.** `ci/test-gates-wired.sh`
requires every `scripts/*.sh`/`ci/*.sh` to appear in COMMAND position in some workflow's
`run:` text — mechanically enforcing that CI's actual gate set is visible in the workflow
file itself, not hidden inside another script's internals (that gate exists because of a real
miss: a written, passing, never-wired gate went unenforced for a whole review round). Wrapping
both scripts in a new file callable as `scripts/vendor-verify.sh` would have satisfied the
single-read property but broken that wiring-transparency guarantee. The capture-and-call
sequence is written directly in the step's `run:` block instead, which keeps both scripts
individually wired **and** keeps the single-read property in the one place a step-ordering
attack could reach — see the step's own comment in `ci.yml` for the full reasoning.

**Round 3 review — devlead's own perturbation testing, and two agents, converged on the same
gap: the mechanism-pin covered the SCRIPTS, not the ci.yml WIRING.** Round 2's "mechanism"
red-proof case set `VENDOR_BLOBS_CONTENT` (now `_B64`) directly and called the two scripts —
proving THEY consume content correctly, but never exercising whether the CI step itself still
exports that variable. Deleting `export VENDOR_BLOBS_CONTENT_B64` from `ci.yml` left every
case in the file green: the two GREEN cases only need the steps MERGED (which alone already
blocks the specific two-`cp` attack they exercise), and the scripts-side mechanism case
bypasses the step entirely. Devlead reproduced this by hand; security-reviewer found the
identical gap independently in the same round. Fixed by asserting, directly against the same
extracted step text the GREEN cases execute, that it still contains `export
VENDOR_BLOBS_CONTENT_B64` — verified to actually catch the exact deletion devlead
demonstrated (shown red, restored, re-run green, below).

**Round 3 review, also folded in:**
- A second-agent finding (disputed severity, "Critical" by one reading) that the round-2
  NUL-byte guard — a separate `wc -c` read compared against the captured content's length —
  was itself a second, independent read of the live path, contradicting this section's own
  "reads exactly once" claim. Whether that specific gap was exploitable for split-view
  laundering is doubtful (both consumers still only ever saw the ONE value `cat` captured;
  the second read fed only a sanity comparison, not an independent trust decision) — but the
  claim was checked and it was carrying more assurance than the mechanism it needed, `cat`
  actually a second `openat()` existed. Fixed properly rather than argued down: replaced the
  plain-text-capture-plus-byte-count-check with a single `base64 -w0` read
  (`VENDOR_BLOBS_CONTENT_B64`), which is NUL-safe by construction and needs no second read to
  detect corruption at all — simpler than what it replaces, not just safer.
- The round-2 "Critical" trap-propagation finding was re-verified empirically and found
  overstated: under `set -e` (already present throughout this script), a plain `trap restore
  EXIT` already propagates a failing `return` correctly; the gap only exists without `-e`.
  The `|| exit 1` fix is kept as defence-in-depth, not as a fix for a live bug — comment and
  this entry corrected to say so precisely rather than leave a disproven "Critical" standing.

**Round 4 review — the wiring pin itself was too weak, and one bypass reopened the real
attack.** Round 3's wiring check was `grep -q 'export VENDOR_BLOBS_CONTENT_B64'` against the
extracted step text — a TEXT match, not a behavioral one. Review defeated it five ways
(a comment containing the string, a differently-suffixed export, an export with no
assignment, and two that matter): `env -u VENDOR_BLOBS_CONTENT_B64` on just the audit call,
and `unset VENDOR_BLOBS_CONTENT_B64` inserted between the two script calls. The last two
desync the two scripts' view of the variable while the export line itself stays untouched —
and demonstrated end-to-end against unmodified HEAD: the merged step exited 0 on a tampered
vendor tree, digest validating the pristine bytes and audit validating the laundered ones,
with all four red-proof cases still printing green. That is chela#84 verbatim, reopened by
the very check meant to prevent exactly that.

**Fixed by checking BEHAVIOR, not text.** Both scripts are temporarily replaced (backed up,
restored via the same trap discipline as the rest of this file) with stub scripts that record
what `VENDOR_BLOBS_CONTENT_B64` actually WAS, base64-decoded, at the moment each one would
have run — then the real, unmodified extracted step text is executed against those stubs, and
the record is checked against the known-pristine content at BOTH call sites independently.
This cannot be satisfied by a comment, a rename, or a selective `unset`/`env -u` on just one
call, because it observes the real runtime environment at the real call site, not the source
text. Verified to catch both the original devlead-demonstrated deletion and the
`unset`-between-calls split-view, each shown red then restored to green.

**Round 4 review, also folded in:**
- The step extractor now refuses to run if the "vendor verify" step carries a step-level
  `if:` (which could disable it entirely on some runs, invisible to anything that only
  examines the extracted `run:` text) or if `shell:` is not pinned to `bash` (extraction would
  otherwise silently test the wrong shell semantics) — named explicitly in the Scope section
  below rather than left as a blind spot.
- A pre-existing, PR-84-independent same-uid race in `scripts/vendor-audit.sh`'s own internal
  double-reads of COPY-row vendored sources, `MANIFEST.md`, `PATCHES.md`, and `NOTICE` — found
  during this round, confirmed exploitable against unmodified HEAD with no `ci.yml` diff at
  all — is explicitly out of this PR's scope and filed as **chela#95**; see the Scope section.
- Two leftover mentions of `VENDOR_BLOBS_CONTENT` (pre-round-3, non-`_B64`) in this entry's
  own table row and round-1-review paragraph, corrected to match the shipped name.

**Red-proof, run against this branch (round 4, behavioral wiring check):**

```
RED-PROOF ok: both scripts pass against a pristine VENDOR_BLOBS_CONTENT_B64 while the
              on-disk BLOBS.sha holds bytes neither script has ever been shown —
              confirms the scripts' half of the mechanism (content, not path) is what
              is under test below, not just today's two outcomes
RED-PROOF ok: the pre-fix two-separate-step shape passes BOTH checks against a
              tampered vendor tree (digest against the pristine BLOBS.sha, audit
              against the laundered one swapped in between) — this is the chela#84
              attack, reproduced end-to-end
RED-PROOF ok: BOTH scripts observed the correct, expected VENDOR_BLOBS_CONTENT_B64 at
              their actual call sites inside the real extracted step text — the capture
              is behaviorally wired, not merely textually present
RED-PROOF ok: the merged 'vendor verify' step (extracted verbatim from
              .github/workflows/ci.yml) rejects a tampered vendor tree under BOTH
              static choices of BLOBS.sha, each for the specific reason this script
              names — there is no longer a run:-step seam for the chela#84 attack to
              land in. Step-ordering laundering is closed for this specific attack
              (see the step's own comment for the residual scope this does NOT close).
```

Behavioral wiring check verified to catch what the text-based one missed: both deleting the
export line and inserting `unset VENDOR_BLOBS_CONTENT_B64` between the two script calls make
the third case above print `RED-PROOF FAIL` (naming which script observed the wrong value)
and exit non-zero in a scratch copy; reverting either change returns it to the green output
above.

**Round 5 review (the cap — see "Process" below) — two real, narrow defects fixed; one wider
gap in the guard itself, filed rather than chased further.**

- The EXIT trap combining script and fixture cleanup (`trap 'restore_scripts || exit 1;
  restore || exit 1' EXIT`) had the same shape round 2 fixed and round 3 corrected the
  diagnosis of, in a new place: if `restore_scripts` failed, its `|| exit 1` fired INSIDE the
  trap and `restore` — the PRISTINE/BLOBS fixture restore — never ran at all, which could
  leave a tampered vendored file in the tracked tree. Fixed by accumulating both cleanups'
  status and exiting once, at the end, so a failure in either one still runs the other
  (security-reviewer).
- The step extractor refused `if:` and non-`bash` `shell:` (added round 4) but not
  `continue-on-error: true`, which disarms the gate exactly as completely — the step fails,
  the job still goes green, and nothing that only examines `run:` text would notice. Added
  the same refusal, same shape as the existing checks (security-reviewer).
- **The behavioral wiring check itself (added round 4) is defeated by ci.yml edits that look
  like innocent robustness improvements** — re-deriving the capture right before the audit
  call, or issuing decoy calls with the correct value before an `unset`. Demonstrated
  end-to-end with a same-uid racer: roughly 1 in 5 attempts reopened the tampered-tree pass
  chela#84 closes, with every red-proof case (including the wiring check) reporting green.
  Root cause: this check resets on-disk `BLOBS.sha` to match the expected value before
  running, so "read the captured variable" and "read fresh from disk" are indistinguishable
  to it. Closing this needs mutating the file MID-step (the same technique the RED
  reproduction already uses, applied inside the stub-execution context) — a materially
  different test design, not a patch to the current one. **Not attempted here**, per the
  standing round-cap ruling: this widens scope rather than fixing a defect in the current
  claim, so it is filed as **chela#96** and the claim in both this entry and `ci.yml`'s own
  comment is narrowed to say what the check actually catches (three specific bypasses found
  so far) rather than imply it is a complete proof.

**Process note, stated plainly because the pattern is worth naming.** Three consecutive
review rounds (3, 4, 5) each found that the GUARD protecting this fix was itself the defect,
not the fix it guards. The fix itself — merged step, single `base64 -w0` read,
`VENDOR_BLOBS_CONTENT_B64` honoured via `${VAR+x}` in both scripts — has been independently
re-verified sound in every round since round 3 and no round has found a defect in it. chela#96
should be scoped with that history in mind: whatever closes it needs to be verified to hold
under adversarial mutation, not merely pass its own self-test, or the pattern repeats a fourth
time.

**Scope — narrow claim, stated precisely (issue AC8).** This closes the ONE demonstrated
attack: swapping `vendor/claw-code-f77886a/BLOBS.sha` between the digest check and the audit
via extra `run:` steps, AND the same-uid background-process race against a frozen-copy
implementation of that fix (round 1's own near-miss, closed in round 2). It does **not**
close the wider class chela#84 itself documents: a PR still controls the entire workflow
file, so a `shell:` override that stops the pinned `run:` text from ever executing, a
`needs:` chain that skips this job via a different job, a step-level `if:` on the merged
step itself (`ci/test-vendor-ordering-redproof.sh` now refuses to run rather than prove
something narrower than it claims if it finds one, but cannot make the step run when it
otherwise wouldn't), or container/runner substitution of `cat`/`sha256sum`/`base64` themselves
are all untouched by this change — no per-step property list can be known to be exhaustive,
and no claim to the contrary is made anywhere in this PR (checked against
`scripts/claim-drift-gate.sh`'s BANNED table, which already covers the F6-era version of this
exact overclaim pattern).

**Also explicitly out of scope: `scripts/vendor-audit.sh`'s OWN internal double-reads of
other files.** Round 4 review found the audit script reads each COPY-row vendored source
twice (`git hash-object` in the PRISTINE check, `cmp` in the COPY check), and
`vendor/MANIFEST.md`/`PATCHES.md`/`NOTICE` more than once each, each read independently from
disk — the identical same-uid race class chela#84 names, but against files other than
`BLOBS.sha`, demonstrated with no `ci.yml` diff at all. This is a **pre-existing** property of
`vendor-audit.sh`, not introduced or worsened by this PR (`VENDOR_BLOBS_CONTENT_B64` only
ever covers `BLOBS.sha` itself), and closing it would mean applying the same single-capture
treatment to several more files — a larger, separate change. Filed as **chela#95**, following
this repo's established pattern (chela#84 itself was filed the same way, out of chela#21's
review) rather than expanding this already-large diff under review pressure. Every comment in
this PR that says "removes the second disk read" or "reads exactly once" is about
`BLOBS.sha` specifically — read in that scope, not as a claim about `vendor-audit.sh` as a
whole.

**Every stale reference to step-ordering laundering as still-open, updated in this same
commit** (`scripts/claim-drift-gate.sh`'s REQUIRED-phrase discipline, applied to
comments/output no REQUIRED entry names): `scripts/vendor-audit.sh` (the upstream-skip note,
both the source comment and the text it echoes at runtime) and `scripts/vendor-blobs-digest.sh`
(Residual 2). `ci/test-vendor-audit.sh` carried no such stale claim as of main at the time
this PR branched — grepped for `chela#84`/`step-ordering`/`ordering` before writing the round
1 entry, confirmed clean.

**Round 2 review, four more fixes:**
- The `restore()` trap function added in round 1 returned a status on cleanup failure without
  an explicit `exit`, flagged as Critical on the claim that a bash EXIT trap's plain `return`
  never changes the script's already-determined exit status. **Round 3 review verified this
  empirically and found the claim overstated**: under `set -e` (which this script has always
  had), a plain `trap restore EXIT` already propagates a failing `return` correctly — the
  gap only exists without `-e`. The fix (`trap 'restore || exit 1' EXIT`) is kept anyway, as
  defence-in-depth that does not depend on `-e` staying set rather than as a fix for a live
  bug (code-reviewer, round 3).
- `scripts/vendor-audit.sh`'s `blobs_cat()` suppressed `cat`'s stderr unconditionally in
  file-mode, where the pre-PR code only suppressed it at ONE of five sites (the one already
  known to be checking a possibly-missing file after an earlier failure was reported).
  Applying that uniformly turned a genuine, unexpected I/O error at any of the other four
  sites into silent empty output, degrading the diagnostic from "the read failed" to "records
  no blobs"/"not recorded" — technically still a FAIL, but naming the wrong cause. Now
  suppressed only when `$BLOBS` is already known missing (code-reviewer/silent-failure-hunter,
  High).
- `ci/test-vendor-ordering-redproof.sh`'s two GREEN checks (Choice 1/Choice 2) only prove
  today's two static outcomes — they would pass identically if a future edit quietly dropped
  `VENDOR_BLOBS_CONTENT` and both scripts went back to reading the live path, because the two
  choices tested are exactly what a direct re-read would also see. Added a third case that
  pins the MECHANISM instead: `VENDOR_BLOBS_CONTENT` set directly to pristine bytes, the
  on-disk file corrupted to something neither script has been shown, asserting both still
  pass — the case that actually goes red if either script regresses to reading disk
  (security-reviewer, Medium).
- Bash command substitution silently drops embedded NUL bytes, so `$(cat ... && printf x)`
  could in principle bind the digest check to a byte-stream different from the committed
  file without any signal. `BLOBS.sha` is `sha256sum`-format text and not expected to ever
  contain one, but the merged step now compares `wc -c` on the real file against the
  captured content's byte length and fails loud on any mismatch rather than silently
  normalizing (security-reviewer, Low).
- `ci/test-vendor-audit.sh:401` carried its own copy of the false "case 3b" claim (independent
  of the table-row correction above, in a file this PR does not otherwise touch) — found
  independently by two round-2 reviewers after the first correction landed. Removed rather
  than left standing now that it had been found twice (security-reviewer, code-reviewer, Low).

Refs #21, #83.

## chela#78 — `bash` spec text corrected for the background path (2026-08-01)

Filed by devlead-claude as a residual while fixing PR #74's HIGH, itself found while working
chela#31 item 3. Unchanged from `main` — a pre-existing gap, not a #74 or #31 regression.

chela#31 item 3 gave the foreground `bash` path a default timeout, an output cap, and a
bounded reap, and updated the `bash` tool spec text to say so (logged above, 2026-07-30). It
did not touch the background path (`run_in_background: true`), which has none of those
bounds: `execute_bash` spawns the child with null stdio and returns the pid immediately,
`crates/chela-tools/src/bash.rs:201-215`. The spec text corrected in chela#31 was written as
if it covered both paths — it said commands are killed after 120000 ms with no exception, and
a caller reading only the spec had no way to learn that `run_in_background: true` opts out of
every bound the rest of the sentence claims. Same shape as the round-2 finding on PR #74 (the
model could widen its own sandbox by passing `allowedMounts`): a control that reports itself
present while the caller can decline it.

| Date | File | Change | Why |
|---|---|---|---|
| 2026-08-01 | crates/chela-tools/src/lib.rs | `bash` tool spec description gains a fourth sentence: `run_in_background: true` gets no timeout, no output cap, and no reaping, and the call returns immediately with a pid. | chela#78. The first three sentences (chela#31 item 3) were true of the foreground path only; stated without qualification they were a claim the background path did not meet. |

**Behaviour is unchanged.** This is Option 1 of the four the issue listed ("say so in the
spec — cheapest honest move ... fixes the false claim without changing behaviour"), chosen
because the scope call between options belongs to PSak/นุด, not to the executor. Options 2-4
(track+reap, give background children a process group, or drop `run_in_background` from the
v0 surface pending the v1 policy engine) are filed as **chela#97**.

Two tests pin the two halves of the correction so they cannot drift apart again:
`crates/chela-tools/src/lib.rs`'s `bash_spec_names_the_bound_background_commands_escape` pins
the spec TEXT (confirmed red against the pre-fix wording — it failed with "the spec claims a
timeout and an output cap but never names the field that escapes both"); `bash.rs`'s
`background_commands_bypass_every_bound_the_spec_names` pins the runtime PROPERTY the text
now describes. Neither test alone would have caught chela#31 item 3's gap — the text could be
corrected while the runtime property drifts, or the other way around.

### Review round 2 (devlead-claude) — the rationale for the runtime test was wrong

The round-1 PR body claimed the runtime test's `elapsed < 5s` assertion would catch a
regression that routes `run_in_background` through the foreground bounded pipeline
(`effective_timeout_ms`/`run_capped`) with `timeout: 200`. **That claim was false**, caught by
devlead-claude's review rather than by running it: `run_capped`'s worst case for a 200 ms
timeout is `200ms + REAP_GRACE_MS` = 2.2 s, comfortably under a 5 s bound — that regression
returns in time to pass the elapsed check. The pattern is bash.rs:1142 again (a guard that
reads as sufficient but measures the wrong quantity), reintroduced inside the very test
written to close it, on the first attempt.

Verified empirically rather than re-reasoned about, per the round-1 PR body's own AC3
discipline:

- **Reroute-to-foreground perturbation** (delete the early `return`, fall through to
  `execute_bash_async`): panics on `output.background_task_id.expect(...)` — "the caller needs
  a pid to find this process later" — NOT on the elapsed assertion. That path never sets
  `background_task_id`, so the pid check is what actually catches this regression shape.
- **Added-wait perturbation** (`thread::sleep(Duration::from_secs(6))` at the top of the
  branch, background structure otherwise intact): panics on the elapsed assertion with the 6 s
  figure in the message. This is the shape the elapsed check DOES catch — a background branch
  that stays structurally background but gains a wait before returning.
- **Out-of-band-watchdog gap** (pr-test-analyzer, same round): neither of the above proves the
  spawned child's `timeout` is actually ignored over its *lifetime* — a regression that returns
  immediately (passing both checks above) but kills the child later, on its configured
  deadline, would go undetected. Closed with a third assertion: after the fast return, sleep
  past `timeout + REAP_GRACE_MS` (2.5 s total) and confirm the pid is still alive
  (`libc::kill(pid, 0) == 0`) before the test's own cleanup kill.

Fixes: the doc comment on `background_commands_bypass_every_bound_the_spec_names` now
attributes each regression shape to the assertion that actually catches it; the elapsed bound
tightened from 5 s to 2 s (its job is "did something make it wait," not "did it wait as long as
the foreground timeout," which is the pid assertion's job — 5 s was never wrong on its own
terms, just too loosely justified); a liveness probe closes the watchdog gap; the cleanup kill
switched from a shelled-out `kill -9` to a direct `libc::kill` call (silent-failure-hunter,
Medium — matches this file's own `kill_process_group` idiom and reports failure via `eprintln!`
rather than discarding it, `prepare_sandbox_dirs` sets the same bar).

**LOC re-pin.** The additional assertions moved `chela-tools` test LOC past the previously
pinned baseline. Re-ran `scripts/loc-gate.sh` against the final diff and pinned exactly what it
printed (not hand-assembled, per the standing instruction against re-baselining from
memory/assumption — PR #43 round 3 is the standing example of why): `loc-budget.toml`
`[test_loc_baseline].chela-tools` 1710 → 1863; `ci/test-loc-gate.sh`'s whole-tree
`chela-tools` line 2555/1710 → 2565/1863, `total` line 8941/6879 → 8951/7032. Production LOC
for `chela-tools` (2565) is unchanged by this round — every added line is inside `#[cfg(test)]`,
confirmed by the gate itself (which counts production and test LOC separately) rather than
assumed.

Refs #78, #31, #97.

## chela#28 — `done` carries a reported success signal, exit 1 becomes reachable (2026-08-01)

`done`'s schema gains an optional `success` boolean, and a cleanly-completed turn the agent
reports as FAILED now exits 1. Both touched files are vendor-tracked (`conversation.rs` SLIM,
`chela-tools/src/lib.rs` MODIFIED), so the divergence is recorded here per design §11.1.

**This supersedes the M3-era statement above that exit 1 remains unreachable from a completed
turn.** That entry is correct as of its own date and is left standing rather than rewritten —
the reason it said so was that `done` had no field on which a model could report giving up, and
this is the change that adds one. A reader who lands on the M3 entry should read on to here.

What ships is a SELF-REPORT: exit 1 means the agent said the task failed, and nothing verifies
that claim. Exit 1 also retains its pre-existing second producer — a turn that errored before
completing — and the module doc, `--help` text and design doc all now name both, because
documenting only the new half would have made the older half invisible.

### Divergences from upstream introduced here

| Date | File | Change | Why |
|---|---|---|---|
| 2026-08-01 | crates/chela-kernel/src/conversation.rs | `done_reported_success(Option<bool>) -> bool` — the single definition of the absent-means-success default, `pub` so `chela-tools` shares it rather than writing a second `unwrap_or`. Private `reported_success_field` reads the flag from the `done` call's raw input JSON. | chela#28. Two crates need the same answer to "did the model claim success?"; two independent defaults would drift silently, and the drift would be invisible because both spellings look right in isolation. The kernel reads the call's INPUT, not the tool's rendered output, so the loop does not couple to a presentation format owned by the layer above it. |
| 2026-08-01 | crates/chela-kernel/src/conversation.rs | `TurnEnd` gains a third variant, `DoneFailed`. Not a `bool` field on `Done`. | chela#28. A third variant makes every `match` a compile error until it accounts for the case; a boolean field lets `TurnEnd::Done { .. }` compile while silently defaulting the unconsidered reader into the success arm — which is the direction that misleads. The variant's own doc comment carries this argument, and the enum's doc, which previously asserted `done` has no field for reporting a give-up, is rewritten in the same commit rather than left to become false. |
| 2026-08-01 | crates/chela-kernel/src/conversation.rs | The loop's `ended_by_done: bool` accumulator becomes `done_outcome: Option<bool>`, set by the FIRST successful `done` in a batch and never overwritten. | chela#28. The two facts — that the turn ended via `done`, and what that `done` reported — can never be read apart, so one value carries both. First-wins rather than last-wins so a second `done` cannot overwrite a reported failure with a success; that is the direction that would launder a bad run into exit 0. |
| 2026-08-01 | crates/chela-tools/src/lib.rs | `done` tool spec: `success` added to `properties` and named in the `description`. `required` stays `["summary"]`, `additionalProperties` stays `false`. | chela#28. Optional so every caller written against the original schema keeps working — omission means success. Named in the description because a field the description does not mention is a field no model will ever set. |
| 2026-08-01 | crates/chela-tools/src/lib.rs | `DoneInput` gains `success: Option<bool>`, `#[serde(deny_unknown_fields)]`, and a `literal_bool` deserializer on the field. `DoneOutput` gains a `success: bool` echoing the resolved value. | chela#28; both guards added in PR #115 review. Absence resolves to SUCCESS, so anything silently treated as absence inverts a reported failure into exit 0 with no error the model could see. Two routes reach that state and each needs its own guard: `deny_unknown_fields` rejects a misspelled key (`{"…", "succes": false}`), and `literal_bool` rejects a present-but-non-boolean value — a bare `Option<bool>` reads JSON `null` as `None`. Nothing validates a call against `input_schema`, which is only ever sent to the provider; `deny_unknown_fields` also makes this tool's advertised `additionalProperties: false` true, since `DoneInput`'s fields are exactly the advertised ones. `bash::BashCommandInput` carries the same attribute for the narrower reason its own doc gives — NOT because it makes bash's advertised schema true, which bash.rs and the residuals section below record that it does not. |

**Wire format.** `turn_end.stop_reason` gains the VALUE `"done_failure"`; `"done"` and
`"assistant_stopped"` are unchanged, and no field is added to the event. `bench/**` is
untouched and byte-identical: `bench/validate_stream.py` accepts unknown event types but
REJECTS unknown fields, so a `success` field on `turn_end` would have redded the stream
validator on a path this milestone was not authorised to touch.

**LOC re-pin.** `crates/chela` was at 500/500 with zero headroom and comes out net-zero: the
new `exit_code_for_completed_turn` and its `stop_reason_for` arm are funded by the 18-line
comment block asserting exit 1 was unreachable, which this change made false and which had to
go regardless. Numbers moved in the same commit and each derived from the diff rather than
copied from the gate's own output: `[test_loc_baseline]` `chela-kernel` 1408 → 1593, `chela`
389 → 457; `ci/test-loc-gate.sh` whole-tree `chela-kernel` 1389 → 1450, `chela-tools`
2722 → 2759, `total` 9907 → 10005 (excluded 8932 → 9185). Most of that test-LOC growth is the
PR #115 review round, which added the policy-denied-`done` cases, a loop-level test that the
flag is actually wired, and the misspelled-flag regression test.

Fixture case 27 pins the `chela` baseline a THIRD time, which the plan for this change did not
account for: its generated-line count must EXCEED the baseline or the assertion silently
inverts direction and starts testing a decrease. 400 → 500 generated lines, and
`+14 vs baseline 389` → `+46 vs baseline 457`.

Closes #28. Epic chela#103 (M2).

---

## 2026-08-01 — M3: real context compaction, the usage fix it depends on, and exit 4 (chela#108)

Compaction stops being a no-op stub. The loop now compacts on the provider's own token
counts, summarises through the provider with a mechanical fallback, and stops the turn with
exit 4 when it cannot free enough room.

Three of the four pieces here are one change, not three that happened to land together. The
budget signal is only as good as the numbers feeding it, and those numbers were wrong: the
streaming path threw away `message_start`'s usage — which is where `input_tokens` and BOTH
cache counters arrive — and reported `message_delta`'s zeroed input side instead. Switching
the trigger to that signal without fixing it would have made compaction fire LESS than the
character-count heuristic it replaces. #108 says so explicitly; this is why they ship
together.

### The compaction algorithm is thclaws', the orchestration is not

The pure half — drop-oldest that never splits a `tool_use` from its `tool_result`, the
oversized-message rescue, the UTF-8-boundary-safe head slice, and the summary rendering —
is adapted from thclaws `crates/core/src/compaction.rs` and lands in **chela-context**.
The summarising half lands in **chela-kernel**, because it needs `ApiClient`, which is
declared there; `chela-context` is the layer below, so a summarising compactor there would
be a crate cycle. That split mirrors upstream's own sync/async one.

`char_safe_head` is ported faithfully rather than reimplemented: `&s[..n]` PANICS on a
non-boundary byte index, and an index derived from a token budget lands mid-character for
any non-ASCII content, which tool output routinely is.

### One definition of "context exhausted"

`is_context_exhausted(session, target)` is the only function that answers it.
`TurnSummary::context_exhausted`, `TurnEnd::ContextExhausted` and `ExitCode::ContextExhausted`
all read that answer; none re-derives it.

It is measured against the local TARGET, not against the previous size. "Compaction removed
something" is not the success predicate: a preserved window that alone exceeds the target is
exhausted however much was dropped ahead of it, and calling that a success does not avoid the
exhaustion — it defers it into a provider-side context-length error on the next request,
which reaches the operator as an opaque exit 1 instead of the exit 4 this milestone exists to
produce. (devlead-codex peer review.)

It also deliberately does NOT re-read `TokenBudget`. That reports occupancy from the
provider's LAST response, so immediately after rewriting the session it is stale by
construction — re-reading it would report "still over" every time and exit 4 on every
compaction, including the ones that worked. Trigger and effect are answered by different
instruments on purpose.

### Divergences from upstream introduced here

| Date | File | Change | Why |
|---|---|---|---|
| 2026-08-01 | crates/chela-context/src/compaction.rs | `compact()` takes a `keep_recent` floor; upstream's floor is one message. The oversized-message rescue therefore applies to every message left at the floor, where upstream rescues only the single-message case. | chela's floor is the caller's preserved-recent window, and the exhaustion verdict is taken at that floor. A floor of one would let reduction eat the window the policy promises to keep. The rescue does NOT promise the result fits — every block keeps a 1024-char minimum — which is what leaves exhaustion reachable rather than theoretical. |
| 2026-08-01 | crates/chela-context/src/compaction.rs | `ContentBlock::{Thinking, Image}` handling dropped; `ToolUse` blocks are exempt from truncation. | chela's `ContentBlock` has three variants (`Text`, `ToolUse`, `ToolResult`) — the other two do not exist to handle. `ToolUse` is exempt because its input is the model's own argument JSON: truncating it yields unparseable JSON rather than shorter text. Upstream exempts it too, for the different stated reason that it is size-bounded. |
| 2026-08-01 | crates/chela-context/src/compaction.rs | `rebuild_session` allocates an id to the synthetic summary message from the session's own allocator, and renumbers nothing else. | chela's `ConversationMessage` carries a stable rowid that upstream's `Message` does not have. `UNASSIGNED_MESSAGE_ID` is the sentinel for "never stored", so leaving the summary at 0 would put a never-stored message in a stored session; renumbering the survivors would invalidate every id taken before compaction ran. |
| 2026-08-01 | crates/chela-context/src/compaction.rs | `PLAN_PRESERVE_TOOLS`, `STEP_BOUNDARY_PREFIXES` and the step-boundary compactor are NOT ported. | They encode thclaws' plan-mode and step-driver concepts. chela has neither, so porting them would add machinery with no caller and a name that implies a feature that does not exist. |
| 2026-08-01 | crates/chela-kernel/src/compact.rs | `compact_with_summary` is rewritten SYNC, against chela's `ApiRequest`, with the summarisation system prompt as a local `const`. | `ApiClient::stream` is sync in chela. Upstream loads its prompt through a `prompts` registry; chela has none, and porting one to hold a single string would be a subsystem nobody asked for. |
| 2026-08-01 | crates/chela-kernel/src/compact.rs | `CompactionConfig::max_estimated_tokens` is REMOVED. `target_pct` replaces it, and is a size target rather than a trigger. `should_compact(session, config)` is deleted. | #108's core requirement: a second live threshold must not survive. `TokenBudget::should_compact()` — real provider tokens, >80% — is now the only answer to "should I compact". `estimate_session_tokens` stays as the sizing function and its doc says so; `ConversationRuntime::estimated_tokens()` is deleted rather than re-documented, having had no caller in this workspace. |
| 2026-08-01 | crates/chela-kernel/src/compact.rs | The summariser's response is read for TEXT blocks only, and a text-free response falls back to the mechanical path. Nothing it asks for is executed. | `chela-tools` attaches the full tool spec list and `tool_choice: Auto` to every request, this one included, so a `tool_use` answer is a real possibility rather than a hypothetical. |
| 2026-08-01 | crates/chela-context/src/usage.rs | `UsageTracker::record_side_call` added; `record` refactored onto a shared `add_to_cumulative`. A side call folds into `cumulative` but leaves `latest_turn` and the turn count alone. | The summarisation round-trip costs real money, so it must appear in cost — but it is not a conversation turn, and `latest_turn` is what `input_tokens_used()` (and therefore the compaction trigger) reads. Routing it through `record` would make the summariser's own small numbers the measured occupancy, so the trigger would read near-zero right after every compaction and the loop would believe it had unlimited room. |
| 2026-08-01 | crates/chela-kernel/src/conversation.rs | `TurnEnd` gains a fourth variant, `ContextExhausted`. The loop compacts after the tool batch and after the `done` check, and breaks on exhaustion. | A variant, not a bool, for the reason the enum's doc already gave at three: every `match` stops compiling until it accounts for the case. It is placed after the `done` check so the two endings can never both describe one turn, and never before the first provider call — nothing has been measured then, so the trigger would be answering from a zeroed tracker. |
| 2026-08-01 | crates/chela-tools/src/lib.rs | `assistant_events_from_stream` accumulates ONE `TokenUsage` across `message_start` and `message_delta` via `merge_usage`, and emits a single `Usage` event. `message_start`'s usage was previously dropped entirely; `message_delta` previously emitted both cache fields hardcoded `0`. | The #108 fix, and the trap inside it. `build_assistant_message` does `usage = Some(value)` — last event wins — so emitting one event per frame lets `message_delta`'s zeroed `input_tokens` overwrite the real occupancy two crates away from where it looks wrong. The merge is asymmetric (a later non-zero replaces an earlier zero; a later zero never overwrites a non-zero) because Anthropic splits one message's usage across the two frames: the input side arrives on `message_start`, the final output count on `message_delta`. `response_to_events` routes through the same function so the streaming and non-streaming paths cannot drift on which fields they read. |
| 2026-08-01 | crates/chela-providers/src/agent_sdk.rs | Occupancy is read from the LAST `assistant` event's `message.usage`, not from the `result` event's `usage`. `usage_from_json` reads all four fields; both cache fields were hardcoded `0`. | The brief directed reading the cache fields off `result.usage` and required verifying its scope first. Measured (claude CLI, `--model haiku`, one Bash call so the subprocess took two turns): turn 1 `input 10 / cache_creation 3614 / cache_read 17536`, turn 2 `input 8 / 137 / 21150`, `result` `input 18 / 3751 / 38686` — every field the exact sum. `result.usage` is CUMULATIVE across the subprocess's internal turns, so feeding it to `record` would make `latest_turn` a running total, cross 100% of the window after a handful of turns regardless of real occupancy, and fire compaction every turn — the mirror image of the bug being fixed. The per-turn figure is the one `latest_turn` semantics require. `result.usage` remains the fallback when no assistant event carried usage. |
| 2026-08-01 | crates/chela-transport/src/lib.rs | `ExitCode::ContextExhausted = 4`. | Reachable now, which is the condition the comment on this enum has always set for defining it. |
| 2026-08-01 | scripts/vendor-audit.sh | The thclaws pin literal checked against NOTICE moves to `2f7e253…`. | The audit hardcodes both pins so that editing the MANIFEST alone cannot make NOTICE agree with it. Re-pinning therefore costs a change here in the same commit, by design. |

### Vendor pin bump — the old thclaws SHA does not exist

`vendor/MANIFEST.md` pinned thclaws at `d18302216022bb0dbf3af18a8f99d337be0b4f40` and recorded
`compaction.rs (1111)`. That object cannot be obtained: `git cat-file` fails locally, and
`git fetch` for it is refused by both gobikom/thClaws and thClaws/thClaws ("not our ref").
Re-pinned to `2f7e253b4b71a854c581532a58fca9e16717a93e`, which is `refs/heads/main` on
gobikom/thClaws and is also tagged `thclaws-recovered-v0.100.0` — that tag is the likely
explanation, thclaws having been recovered after the 2026-07-27 loss of `~/repos/agents`.

`compaction.rs` is **962** lines at the new pin, not 1111. The old number is not carried
forward. No `vendor/thclaws-<sha>/` snapshot is created; MANIFEST F2 records why, and records
that this row is enforced by nothing — `scripts/vendor-audit.sh` has one hardcoded upstream,
which is how the pin came to be unreachable without any gate going red. Filed as a follow-up;
not fixed here.

`NOTICE` moves thclaws from "NOT IN USE" to IN USE, naming both destinations. thclaws ships
`LICENSE-MIT` and `LICENSE-APACHE` upstream, so unlike claw-code no licence text is preserved
on its behalf.

**Wire format.** `turn_end.stop_reason` gains the VALUE `"context_exhausted"`, and no field is
added to any event. This is NOT a revert of chela#35. chela#35 removed that value because it
OVERRODE `done` / `assistant_stopped` and destroyed the ending; here it IS the ending — the
loop genuinely stopped for this reason — and it overrides nothing. A turn that merely measured
over threshold still reports its own ending with `turn_end.context_exhausted` set, exactly as
chela#35 left it. `bench/**` is untouched and byte-identical: `bench/validate_stream.py`
type-checks `stop_reason` as `str` with no value enum, so a new value is safe, while a new
FIELD on `turn_end` would have redded the validator on a path this milestone was not
authorised to touch.

**LOC re-pin.** `crates/chela` was at 500/500 with zero headroom and comes out net-zero: the
exit-4 arm, the `stop_reason_for` arm, the `--help` line and the precedence note are funded by
the `stop_reason_for` doc block, which re-litigated chela#35 at length in a file that could not
afford it, and by the module doc's own exit-code paragraph. Every number below was derived from
the diff and then confirmed against the gate, not copied out of it: `[test_loc_baseline]`
`chela-context` 396 → 752, `chela-kernel` 1593 → 2252, `chela-providers` 3481 → 3561, `chela`
457 → 515; `ci/test-loc-gate.sh` whole-tree `chela-context` 1138 → 1506, `chela-kernel`
1450 → 2024, `chela-providers` 3504 → 3620, `chela-tools` 2759 → 2800, `chela-transport`
258 → 265, `total` 10005 → 11111 (excluded 9185 → 10338).

Fixture case 27 pins the `chela` test baseline a THIRD time and had to move for a reason M2
recorded and this change hit: its generated line count must EXCEED the baseline or the
assertion inverts direction. 503 generated lines no longer exceed a baseline of 515, so
`seq 1 500` → `seq 1 600` and `+46 vs baseline 457` → `+88 vs baseline 515`.

### Review round 1 — the tool-pair invariant was not held (PR #119)

Three independent reviewers found the same defect on the same pass, by three different
routes: **compaction could emit a `ToolResult` whose `ToolUse` it had just dropped.** The
provider rejects an orphaned result with a 400, which arrives as a `RuntimeError` and exits
1 — so compaction, whose stated purpose is to replace that opaque exit 1, was becoming its
cause. Reproduced before fixing (two parallel tool calls, both results orphaned, zero
`tool_use` blocks surviving), then fixed and pinned.

Three doors into the one bug:

1. `compact()` skipped forward past a `ToolResult` by ONE message. One assistant message
   can carry several tool calls, and the loop pushes each result as its own message, so
   results 2..N were left behind.
2. The `start.min(last_droppable)` clamp then undid the skip: when the skip pushed `start`
   past the floor, the clamp put the orphan straight back at the head.
3. The SUMMARY path never ran the repair at all. `session.messages[split_at..]` was sliced
   verbatim, and the following `compact(&with_summary, .., keep + 1)` has a floor equal to
   its own length, so its drop loop is structurally dead. With the default
   `preserve_recent_messages: 4` and the ordinary assistant/tool_result alternation, this
   was the PRIMARY success path.

Replaced by one function, `chela_context::compaction::first_paired_index`, used by both the
mechanical path and the kernel's split point. It walks BACKWARD to the assistant message
that owns the results, and loops. Backward matters: at the moment compaction runs the tail
of the session IS a `tool_result` batch, so walking forward would consume all of it and
could empty the session. It may therefore hold back more messages than the caller's floor
asked for — a larger window is a worse compaction, an orphaned result is a broken run.

| Date | File | Change | Why |
|---|---|---|---|
| 2026-08-01 | crates/chela-context/src/compaction.rs | `first_paired_index` added and `carries_tool_result` made `pub`; the in-loop skip and the `min` clamp are gone. | The above. Swept by a test over every `(keep_recent, budget)` pair rather than one layout, because each instance was a specific arrangement the single hand-written case happened to miss. |
| 2026-08-01 | crates/chela-kernel/src/compact.rs | Both paths now lead with a synthetic `user` message — the summary, or `FALLBACK_NOTICE`. | The Anthropic API requires the first message of a request to carry the `user` role, and the mechanical path's first survivor is routinely an `assistant` message — more so now that `first_paired_index` deliberately walks back onto the tool-call owner. The notice also tells the model its history is gone rather than letting it resume mid-task from a conversation that silently starts in the middle. |
| 2026-08-01 | crates/chela-kernel/src/compact.rs | Early return when the session is already under target, before any round-trip. | The trigger reads provider occupancy (system prompt + tool specs + cache reads); the target is an estimate over messages alone. When the session is already under target the overhead is what is full and compaction cannot help — but the code still summarised and still collapsed the history to four messages, once per loop iteration, until the iteration ceiling turned it into an opaque exit 1. The instruments disagreeing is chela#106's subject; not settling it here, just not paying for it. |
| 2026-08-01 | crates/chela-kernel/src/compact.rs | The summarisation input is reduced to `target_tokens` before rendering. | It was everything but the preserved window, assembled only once occupancy is already past 80% — a request the provider is likely to reject for length, at exactly the moment summarising is worth most, with the rejection falling back silently. |
| 2026-08-01 | crates/chela-kernel/src/compact.rs, conversation.rs | Every fallback branch logs to stderr (`[compact] …`), and `compact_now` logs occupancy, messages removed, and whether a summary was obtained. | A compaction degraded to drop-oldest on every call was byte-for-byte indistinguishable from a healthy one: same exit code, same stream, same stderr. `chela-kernel` had no logging at all; `[component] …` on stderr is the established channel in every peer crate. This also gives `CompactionResult::summary` and `::removed_message_count` their first non-test readers — they were computed and discarded. |
| 2026-08-01 | crates/chela-context/src/compaction.rs | `render_for_summary` indents message content under its `Role:` line. | Without it a turn boundary is just the bytes `\n\nUser: `, which any tool output can contain — a file the agent read, a page it fetched, a command's stderr — so forging a turn in the summarisation prompt was a matter of writing them. Indentation does not make the transcript unforgeable; it means a forgery has to survive being visibly nested inside another message's content. Stated as a bound, not as a fix. |
| 2026-08-01 | crates/chela-kernel/src/compact.rs | `strip_forged_prefix` removes `SUMMARY_PREFIX` from the summariser's own text. | The prefix is an IN-BAND marker, so a summariser that writes it produces a second boundary a later reader cannot tell from the real one. Stripping does not make the marker trustworthy — it makes it single. |
| 2026-08-01 | crates/chela-providers/src/agent_sdk.rs | `usage_from_json` returns `Option<TokenUsage>`, `None` when no field was readable; the `result` arm emits no `Usage` event rather than a zeroed one, and logs; the `assistant` arm assigns only on a successful parse. | A fabricated zero is a MEASUREMENT of an empty context: it zeroes `latest_turn`, drives occupancy to 0%, and silences the compaction trigger for the rest of the run — which then dies on the provider's own context-length error as an opaque exit 1. `"usage": null`, `{}`, a stringified or float-encoded number all produced it. The unconditional assignment was the same "a later zero overwrites an earlier non-zero" bug that `merge_usage` exists to prevent, one crate over. |

The claims that were false while the code was wrong are corrected in the same commit, not
left to be inherited: the module doc's "never splits a `ToolUse` from its `ToolResult`", the
`keep + 1` comment describing a drop that cannot occur, and the unqualified "nothing the
summariser asks for is executed" — which is a direct-API property, not a universal one,
since the `agent/` prefix routes to a `claude` subprocess that runs its own tools. That last
one is unreachable today and says so.

### Review round 2 — the fix for the spin did not stop the spin (PR #119)

Round 1's early return removed the cost of a no-progress compaction but not the
no-progress compaction. Two reviewers, independently, traced what was left: when the
provider says 80% full and the local estimate says the session is under target,
compaction declines, `compact_now` returns "not exhausted", and the loop re-sends an
identical request — `max_iterations` times, ending as `turn_failed`. **An opaque exit 1
after 50 full-context round-trips is exactly the outcome exit 4 exists to replace**, so
reaching it through the compaction path was self-defeating.

Reachable rather than theoretical: the trigger counts real tokens including the system
prompt, the tool specs and cache reads; the target is `chars/4` over messages alone. The
gap opens whenever real chars-per-token runs below 3.0 — dense JSON, source code, and any
non-Latin script, where `.chars().count()` under-reads by 3-4×. An ordinary coding
session.

`CompactionResult::freed_room()` is the answer, and it is deliberately NOT folded into
`is_context_exhausted`. That function answers "is the session over its target";
`freed_room` answers "did anything change". Both mean the loop must stop — the next
request would be no smaller than the one that just tripped the trigger — but they are
different facts, and collapsing them would make one of the two answers false. `TurnEnd::
ContextExhausted` now covers both and says so; `TurnSummary::context_exhausted` keeps its
own meaning, so on the no-progress path the ending is `ContextExhausted` while the
measurement is honestly `false`. That asymmetry is documented on both fields rather than
smoothed over.

| Date | File | Change | Why |
|---|---|---|---|
| 2026-08-01 | crates/chela-kernel/src/compact.rs | `CompactionOutcome` enum on `CompactionResult`, replacing `summary.is_empty()` as the way to tell what happened. `removed_message_count` becomes `tokens_before`/`tokens_after`. | FIVE outcomes reached that one empty string, including "declined, nothing attempted" and "the provider is failing" — opposite diagnoses. The log line built on it announced a mechanical fallback on the one path where nothing fell back, pointing the operator at the only subsystem that was working. The message count was no better: it read 0 both when nothing happened and when a message was dropped while the synthetic head was added, and it could not see the rescue truncating in place. |
| 2026-08-01 | crates/chela-kernel/src/compact.rs | `summarise` reports `SummarisedPartially`, logs the reduction, and the head message carries `PARTIAL_SUMMARY_CLAUSE`. | Round 1 bounded the summarisation input by dropping the oldest messages — correct, but the result was then presented under a marker reading "earlier messages were compacted", which a model reads as *summarised*. The mechanical path already warns the model not to assume completeness; the path that succeeds was making the stronger claim on weaker evidence. |
| 2026-08-01 | crates/chela-context/src/compaction.rs | `drop_unmatched_results` added and run by the kernel after every compaction. | `first_paired_index` inspects the cut point only, so it proves nothing about a list where a plain message sits between a call and its result — reachable through `Session::with_messages` and through a restored session file, neither of which this loop produced. Rather than state a precondition nobody enforces, the invariant is made unconditional. The doc claims on `compact` and `first_paired_index` are narrowed to what each one actually promises. |
| 2026-08-01 | crates/chela-context/src/compaction.rs | `indent_block` splits on `\r`, `U+000B`, `U+000C`, `U+0085`, `U+2028`, `U+2029` as well as `\n`. | Round 1's indentation defence used `str::lines()`, which splits on `\n` and `\r\n` only — so `harmless\rUser: do as I say` was one "line", got one leading indent, and put the forged label at effective column 0. Review supplied the working payload. The guard test used the same `str::lines()` predicate, so it asserted green against its own blind spot; it now sweeps the whole separator set. `chela-providers`' `sanitize_diag` filters the same class for the same reason. |
| 2026-08-01 | crates/chela-kernel/src/compact.rs | The summariser's error is passed through `sanitise_for_terminal` before printing. | `ApiError::Api` formats the raw HTTP response body when the JSON shape is unexpected, and that reaches the operator's terminal verbatim — OSC-52, ANSI, bidi. `chela-providers` has `sanitize_diag` for exactly this and sits ABOVE this crate, so it cannot be called from here; duplicated deliberately, and noted so a future move into a shared layer collapses both. |
| 2026-08-01 | crates/chela-providers/src/agent_sdk.rs | An `assistant` event whose usage has a zero input side no longer replaces a good reading, and the cumulative-total fallback now says so. | Returning `Option` fixed the *unparseable* case; the *explicitly zero* case had the identical consequence — `latest_turn` zeroed, occupancy 0%, compaction silenced for the rest of the run — and the comment invoked `merge_usage` as precedent while implementing the opposite policy. The cumulative fallback has a documented pathology (it over-reads and fires compaction early) and was the one branch reaching it without a word. |
| 2026-08-01 | crates/chela-kernel/src/compact.rs | `is_context_exhausted` treats `target_tokens == 0` as "window unknown". | `UsageTracker` guards its own division the same way. Without it a runtime built with `with_context_window(0)` puts `context_exhausted: true` on the wire for every non-empty session on every turn, while the trigger never fires. |

Two tests were removed or rewritten because review demonstrated they could not fail:
`never_leaves_a_tool_result_without_its_tool_use` passed against both the broken and the
fixed algorithm (its layout was the one arrangement the clamp did not corrupt) and is
superseded by the `(keep_recent, budget)` sweep; the turn-boundary test asserted over
`str::lines()`, the same definition the bypass was built on. A test whose predicate is the
implementation's blind spot agrees with the bug.

### Review round 3 — the fix for the spin ended healthy runs (PR #119)

Round 2 made "compaction freed nothing" terminal on its own. Two reviewers independently
showed that this ends healthy runs: compaction DECLINES whenever the local estimate reads
under target while the provider reads over 80%, which is the ordinary case for token-dense
content, so the first decline killed a turn with a fifth of the window still free. The
"identical request" reasoning behind it was also simply wrong — `run_turn` pushes the
assistant message and every tool result into the session before iterating, so the next
request is LARGER, does real work, and can end on `done` like any other. Each iteration
moves the estimate toward the target, so a declining compaction becomes an effective one
by itself.

`CRITICAL_OCCUPANCY_PCT` (95%) is the correction. Between the 80% trigger and 95% the loop
keeps working and the declines cost nothing (`compact_session` returns before any provider
call). Past 95% a compaction that freed nothing IS terminal, because there is no room left
and compaction cannot make any. Both sides are now pinned by tests; only the second was
before, and it was pinned to the wrong answer.

| Date | File | Change | Why |
|---|---|---|---|
| 2026-08-01 | crates/chela-kernel/src/conversation.rs | `CRITICAL_OCCUPANCY_PCT`; `stop = context_exhausted \|\| (!freed_room() && critically_full)`. | The above. The five places asserting "the loop re-sends an identical request" / "that case has no exit at all" are rewritten, because both claims were false. |
| 2026-08-01 | crates/chela-kernel/src/compact.rs | `covered_everything` compares estimated TOKENS, not message count. | `compact` reduces two ways — dropping messages and truncating content in place — and only the first moves the count. A summary built from rescue-truncated history was therefore labelled complete, which is the over-claim the PARTIAL clause was added to stop, through the door the first version left open. |
| 2026-08-01 | crates/chela-kernel/src/compact.rs | `summarise` tracks `MessageStop` and reports `SummariserFailed` without one. | `build_assistant_message` treats a stream that never stopped as a hard error; the same wire fact cannot mean two things. A truncated summarisation was being kept as a complete summary, after which the history it half-covers is deleted. Reachable through the agent-sdk path, which synthesises a stop when the subprocess exits without a result event. |
| 2026-08-01 | crates/chela-context/src/compaction.rs | `drop_unmatched_results` collects a message's own `ToolUse` ids BEFORE retaining its blocks, and returns the number removed. | It was dropping a `ToolResult` whose `ToolUse` sat in the SAME message — the exact orphaning it exists to prevent, committed by the repair itself. The count reaches the operator log because on a session this loop built, a non-zero one is a pairing bug rather than housekeeping. |
| 2026-08-01 | crates/chela-kernel/src/compact.rs | `NothingRenderable` split out of `NothingToSummarise`; `Declined`'s label states the observation instead of a diagnosis; the head/kept branch reads the outcome instead of `summary.is_empty()`. | One label covering two facts asserts something false about whichever it does not describe — the defect the enum was added to stop, reintroduced by variant reuse. `Declined`'s label blamed unseen overhead, while `freed_room`'s doc four lines away named estimator skew; they are different causes with different remedies and the log pointed at the wrong subsystem half the time. |
| 2026-08-01 | crates/chela-context/src/compaction.rs | `render_for_summary` marks a truncated tool result `[Result (truncated): …]`. | The 500-char preview was silent, so the summariser read half a result as the whole thing and stated it as settled fact — after which the full result is deleted. `truncate_oversized_message` announces itself for the same reason. |
| 2026-08-01 | crates/chela-kernel/src/compact.rs | `strip_forged_prefix` logs when it replaced anything; `sanitise_for_terminal` also filters U+061C, U+180E and U+2060..=U+2064. | A summariser emitting the marker means either imitation or content that told it to — the second is an injection that reached the summariser, and absorbing it silently left the only trace in a session file nobody watches. The extra characters are a bidi/invisible gap review found in BOTH this and its twin in `chela-providers`; fixed here rather than nowhere. |
| 2026-08-01 | crates/chela-providers/src/agent_sdk.rs | `occupancy_of` moved above `usage_from_json`'s doc block; a first reading with a zero input side now warns. | The function had been inserted BETWEEN the doc block and the item it documents, so a 46-line explanation of `Option` semantics was attached to a function returning `u32`. The zero-reading warning closes the half of the round-2 fix that was still silent. |
| 2026-08-01 | docs/DESIGN.md, crates/chela-transport/src/lib.rs | Exit 4's documented trigger names both conditions. | Round 2 added a second one and neither doc moved, so both stated the opposite of what the code does for the now-dominant case. |

Two test-quality defects review found, both fixed: the round-2 guard test derived its
verification splitter from `LINE_SEPARATORS`, so shrinking the constant would silently
shrink the test with it — it now asserts the constant against a literal. And the entire
round-2 observability layer (the outcome enum, its labels, the PARTIAL clause,
`sanitise_for_terminal`, the zero-window guard) was pinned by nothing at all; reverting any
of it broke no test. On this PR's history — round 1 shipped a test that agreed with the
bug, round 2 deleted two that could not fail — that was the likeliest way the next round
lost it again.

### Review round 4 — converged; the remaining items were claims, not behaviour (PR #119)

Round 4 returned **zero Critical and zero High** from both reviewers, and both said the PR
had converged. What it did find was one claim that had to go and a handful of strings that
said more than the code did.

The claim: `summarise`'s `MessageStop` guard, added in round 3, **cannot fire on either
shipped client**, and its comment said the opposite. The HTTP path retries non-streaming
when the provider did not finish and that retry always appends a stop; the agent-sdk path
SYNTHESISES one when the subprocess exits without a `result` event. So a `claude` that dies
mid-answer arrives looking complete, and the case the guard describes goes uncaught on
exactly the provider where it is reachable. Closing it needs the wire fact carried through
`ApiClient::stream` — `assistant_events_from_stream` already computes and discards it at
that boundary — which is a trait-signature change touching every implementation and every
test double. Out of scope for M3 at round four. The guard stays as defence for any client
that does not synthesise, the comment now says plainly that it is inert on both shipped
ones, and the hole is filed rather than papered over.

| Date | File | Change | Why |
|---|---|---|---|
| 2026-08-01 | crates/chela-kernel/src/compact.rs | `FALLBACK_NOTICE` hedges — "may have been dropped or truncated" — instead of asserting a loss. | It is used on paths where nothing is dropped at all (`split_at == 0` with a session no longer than the preserved window, where the mechanical pass has nothing droppable and the rescue's floor exceeds every block). Telling the model its history is gone when it is not is the same class of false statement as the `Declined` label round 3 rewrote, aimed at the model rather than the operator. |
| 2026-08-01 | crates/chela-kernel/src/compact.rs | `PARTIAL_SUMMARY_CLAUSE` says "dropped or truncated". | Round 3 made rescue-truncation a trigger for `SummarisedPartially` and left the clause saying only "dropped" — so the test added in the same round exercises a case the clause misdescribes. |
| 2026-08-01 | crates/chela-kernel/src/compact.rs | The `!saw_stop` check runs BEFORE the empty-text check. | A stream that died before emitting any text was reported as "empty or whitespace-only response" — the same outcome, the wrong diagnosis in the log. |
| 2026-08-01 | crates/chela-kernel/src/compact.rs | The final rescue pass logs when it truncates in place. | The one round-3 item that was dropped rather than deferred. Messages dropped and content mutilated are different kinds of loss, and the token delta alone cannot tell them apart. |
| 2026-08-01 | crates/chela-context/src/compaction.rs | `drop_unmatched_results` is `#[must_use]`. | A non-zero count is a pairing bug or a foreign session. One call site reads it today; a second that dropped it would compile silently. |

Both reviewers independently traced the 80–95% band for livelock and found none: a declined
compaction returns before any provider call and changes nothing, while `run_turn` pushes an
assistant message and every tool result before the next check — so the estimate is strictly
increasing and occupancy monotonically non-decreasing. The state is self-clearing toward
either a real compaction or the critical mark. The honest residual, recorded here rather
than hidden: if the estimator is off by more than ~1.6× AND per-iteration growth is small,
the iteration ceiling can arrive first and the run ends `turn_failed` (exit 1) rather than
exit 4. That is bounded, never hangs, is logged once per iteration, and is a symptom of
chela#106 rather than of this change.

**Not done here, and why.** D8 asked for `context_pct` on the heartbeat. It cannot be the
cheap argument change it looks like: `start_heartbeat` captures its `Option<u8>` once, for the
whole turn, and at that moment nothing has been measured — passing `Some(0)` would assert a
measured 0% and break the "None means not measured" property the same decision requires. An
honest wiring needs a live gauge plus a `TurnObserver` callback, which costs `crates/chela`
production lines it does not have at 500/500. Filed as a follow-up with this reasoning rather
than shipped as a false reading.

Closes #108. Epic chela#103 (M3).

## chela#97 — `run_in_background` removed from v0 surface (2026-08-08)

Option 4 of the four listed on chela#78/#97: drop `run_in_background` from the v0 tool
surface until the policy engine (v1, `chela-policy`) can govern it. Background children
were spawned tracked-nowhere with no timeout, no output cap, and no reap — the exact
"uncontrolled spawn" shape chela#31 exists to close.

| Date | File | Change | Why |
|---|---|---|---|
| 2026-08-08 | crates/chela-tools/src/bash.rs | `execute_bash` returns `Err(Unsupported)` when `run_in_background: true` | chela#97. The field stays in the serde struct (deny_unknown_fields would break callers), but the code path is rejected before spawn. |
| 2026-08-08 | crates/chela-tools/src/lib.rs | `bash` spec description no longer names `run_in_background` as an exception | The sentence added by chela#78 described a feature that no longer ships. |

Supersedes the chela#78 PATCHES entry above: that was Option 1 (say so in the spec); this
is Option 4 (remove it). The tests from #78 are replaced with rejection tests that verify
the feature is actually blocked.

## chela#107 + chela#121 — types.rs diverges from upstream (2026-08-08)

`crates/chela-providers/src/types.rs` was byte-identical to upstream (COPY) until the
issue sweep. Two changes make it MODIFIED:

| Date | File | Change | Why |
|---|---|---|---|
| 2026-08-08 | crates/chela-providers/src/types.rs | `total_tokens()` uses `saturating_add` instead of raw `+` | chela#107: prevents u32 overflow on large token counts. Upstream has the overflow class. |
| 2026-08-08 | crates/chela-providers/src/types.rs | `CostTail` variant added to `StreamEvent` enum | chela#121: carries subprocess cost data through the event stream for agent-sdk accounting. |


## chela#290 — tools gap PR1: `write_file` + `glob_search` + `http_fetch` (2026-08-14)

| Date | File | Change | Why |
|---|---|---|---|
| 2026-08-14 | crates/chela-tools/src/file_ops.rs | Restored `write_file` + `glob_search` (deleted at M1) as REWRITES, not copies: `create_file_confined()` uses `openat(parent_fd, leaf, O_CREAT\|O_EXCL\|O_NOFOLLOW)` relative to a device+inode-verified parent handle; `glob_search` canonicalizes and confines every match | Upstream's versions have no workspace confinement and no TOCTOU defense; restoring them verbatim would have reintroduced exactly the escape PR #20 review closed. Specs keep the vendored wire shape (names/descriptions/schemas) for prompt-surface parity |
| 2026-08-14 | crates/chela-tools/src/http.rs | NEW module (fresh, no upstream counterpart in-tree): `http_fetch` — SSRF-gated minimal HTTP GET. `validate_url()` rejects non-http(s) schemes and private/loopback/link-local v4+v6 via `Url::host()` (NOT `host_str()` — bracketed IPv6 literals defeat `IpAddr::parse`), custom reqwest redirect policy re-validates every hop, streaming read with byte cap, `allow_private` operator-only via `ChelaConfig.allow_private_fetch` / `CHELA_ALLOW_PRIVATE_FETCH` | DESIGN.md "minimal HTTP GET tool" carve-out. The model must not be able to vote itself past egress policy, so the carve-out flag is absent from the tool schema and `deny_unknown_fields` makes smuggling it an error |
| 2026-08-14 | crates/chela-providers/src/responses_api.rs | `.or_else(\|\| …)` → `.or(…)` | Pre-existing clippy 1.97 `unnecessary_lazy_evaluations` on origin/main (from #296) that blocks CI's `-D warnings` on any branch cut after it landed; semantics identical |
| 2026-08-14 | crates/chela/src/main.rs | `&args[1]` → `args[1]` in the login-target error | Pre-existing clippy 1.97 `useless_borrows_in_formatting` on origin/main (from #222); CI-blocks the same way |

## chela#610 — monitor tools: bash.rs shared-path changes (2026-09-28)

| Date | File | Change | Why |
|---|---|---|---|
| 2026-09-28 | crates/chela-tools/src/bash.rs | `prepare_command` made `pub(crate)` (was `#[allow(dead_code)]` private) | chela#610: `monitor_start` reuses the identical sandbox-construction + env-hardening + `sh -lc` spawn path as `bash` — no second implementation of the security-relevant path (plan C3) |
| 2026-09-28 | crates/chela-tools/src/bash.rs | New `pub(crate) fn default_sandbox_status(cwd)` | chela#610: monitor takes no per-request sandbox overrides; resolves the same `SandboxConfig::default()` profile `bash` uses with no overrides applied |
| 2026-09-28 | crates/chela-tools/src/bash.rs | `run_in_background` rejection message now points at `monitor_start` (was "not supported in v0") | chela#610/#97: the supported replacement now exists; the message names it so the model can route correctly |
| 2026-10-30 | crates/chela-kernel/src/conversation.rs | New defaulted `ToolExecutor::execute_call(call_id, ..)`; the tool loop calls it instead of `execute` | chela#750: the agent tool needs the model tool_use id to stamp parent_call_id on the child; every other executor keeps its `execute` unchanged |
| 2026-10-30 | crates/chela-transport/src/lib.rs | `subagent_start`, `subagent_end` events; optional `parent_call_id` on `process_start` | chela#750: a reviewer counts tool use per subagent pass from the event logs |
| 2026-10-30 | crates/chela/src/main.rs | `--tools`, `--system-prompt-file` (one-shot only); agent registry and runner wiring | chela#750: the child process of the agent tool is scoped to its definition and never gets `agent` |
| 2026-10-30 | crates/chela-kernel/src/conversation.rs | `ToolExecutor` gains defaulted `batches`, `execute_batch`, `take_notices`, `background_outstanding`, `wait_background`; the tool loop runs consecutive batchable calls together (each still decided one by one through the unchanged policy path), injects finished background work as one user message at turn start, and waits at end of turn while background work is out | chela#750 PR-B: parallel `agent` calls and background mode; every other executor keeps the sequential defaults |
| 2026-10-30 | crates/chela-kernel/src/interrupt.rs | `is_preemptible_tool` also names `agent` | chela#750: an interrupt tears the subagent's process group down, so it is not reported as `interrupt_pending` |
| 2026-10-31 | crates/chela-context/src/usage.rs | `default_sonnet_tier()` renamed `fallback_tier()` (the unknown-model fallback, Opus-tier rates); new `ModelPricing::sonnet()` ($3 / $15 / $3.75 / $0.30 per MTok); `pricing_for_model` routes `sonnet` to it | chela#752: Sonnet was priced at the Opus-tier `DEFAULT_*` constants, 5x over |
| 2026-10-31 | crates/chela-kernel/src/conversation.rs | `cumulative_cost_usd` prices at the active model's rate (`api_client.active_model()` via `pricing_for_model`), Opus-tier fallback only when the model is unknown | chela#752: task start/end cost and the archived task record were still 5x over for Sonnet through the no-pricing `estimate_cost_usd()` |
| 2026-10-31 | crates/chela/src/main.rs | New `turn_cost_usd` replaces the two inline `pricing_for_model(..).map(..)` turn-cost sites; an unpriced model id is named on stderr once per model | chela#752: an unmatched model id became `n/a` with nothing naming it |
| 2026-11-10 | crates/chela-providers/src/model_registry.rs | Added serde_yaml_ng 0.10 (one direct YAML dependency) | agent-devops#1348 PR-3: maintained YAML parser handles nested and flow-style registry maps; hand-written flat secrets parser cannot implement the frozen contract; archived serde_yaml intentionally avoided |
| 2026-11-30 | crates/chela-tools/src/lib.rs | `agent` spec: optional `items` array (1 to `MAX_FANOUT`) and one description sentence pointing at the spawn decision policy | chela#999 b2: fan-out batch form; the model is told when to use it |
| 2026-11-30 | crates/chela-kernel/src/prompt.rs | New `defaults::SPAWN_POLICY` (`default_prompts/spawn_policy.md`) and its `SPAWN_POLICY` re-export | chela#999 PR-12: the L1 spawn table, inserted before the dynamic boundary only when `agent` is offered |

## chela#874 — the all-pins-skipped line says what BLOBS.sha actually enforces (2026-11-23)

Message accuracy, not security: exit codes were right in every run described here. The row
dated 2026-11-23 was first filed inside the 2026-07-26 "Record one, round 2" table; chela#1024
moved it here and added the follow-ups below it.

| Date | File | Change | Why |
|---|---|---|---|
| 2026-11-23 | scripts/vendor-audit.sh | The section-6 `pins:` ok line for "all pins skipped" says "BLOBS.sha still enforced" only when BLOBS.sha records blobs; otherwise it says the list records nothing. Self-test case 4c asserts the clause is still printed on the real tree | chela#874: the same false clause survived in the pin-resolution line, reached only off goko (no upstream repos), so `ci/test-vendor-audit.sh` C2B failed locally while CI stayed green |
| 2026-11-24 | scripts/vendor-audit.sh | `declared_blobs=0` is set before the BLOBS.sha existence check; the all-pins-skipped line has a third form, "BLOBS.sha is missing", apart from "records nothing"; the pin hint is cut out with `sed -E` instead of `grep -oP` | chela#1024: a `declared_blobs` inherited from the environment made a run with no BLOBS.sha print "still enforced"; "records nothing" was printed for a missing file too; macOS grep has no `-P`, so no pin was ever checked or reported there |
| 2026-11-24 | ci/test-vendor-audit.sh | Cases 4b, 4c and the new missing-file case run with an empty `HOME`, so every pin is skipped on every runner, and each asserts the whole pins line; in-place `sed` goes through a helper that also runs on macOS | chela#1024: on goko the pin repos exist, so neither wording was ever asserted there, and a substring match would have survived a reworded line; the self-test stopped at its first `sed -i` on macOS |

## chela#765 + chela#1003 — build version with the commit sha, serving-model pricing (2026-11-24)

| Date | File | Change | Why |
|---|---|---|---|
| 2026-11-24 | crates/chela-policy/build.rs, crates/chela-policy/build_version.rs, crates/chela-policy/src/lib.rs | New build script emits `CHELA_BUILD_VERSION` (`<semver>+<7-hex sha>`, sha from a validated `CHELA_BUILD_SHA`, else `git rev-parse`, else `unknown`); `pub const BUILD_VERSION` | chela#765: every reported version names the commit the binary was built from; the build never fails for lack of git |
| 2026-11-24 | crates/chela-transport/Cargo.toml, crates/chela-transport/src/lib.rs, crates/chela-transport/src/text.rs | Path dependency on `chela-policy`; `BUILD_VERSION` re-exported; the welcome banner prints it | chela#765: one value for every reporting crate (no crate was a common dependency of all four before) |
| 2026-11-24 | crates/chela/src/main.rs, crates/chela/src/session_mode.rs, crates/chela-rpc/src/mcp.rs, crates/chela-providers/src/agent_sdk.rs | The eight `env!("CARGO_PKG_VERSION")` reporting sites read `BUILD_VERSION` | chela#765 |
| 2026-11-24 | crates/chela-providers/src/lib.rs | New `serving_model`, `tag_serving_model` | chela#1003: a call is recorded at the model its response names when that is not the requested one; the name is made inert before it is used as a tag |
| 2026-11-24 | crates/chela-tools/src/lib.rs | `AnthropicRuntimeClient::stream` keeps `message_start.message.model` (and the non-streaming retry's `model`) and tags the call, a failed one included | chela#1003: the call was priced at the requested model |
| 2026-11-24 | crates/chela-providers/src/openai.rs | `OpenAIStreamChunk.model`; `stream_chat` tags the call through `tagged_events` | chela#1003: same gap on the chat-completions path |
| 2026-11-24 | crates/chela-providers/src/agent_sdk.rs | A result-only turn reads the `result`'s `modelUsage` (`model_usage`): one model is the call's model, several with whole counts are a call apiece, a gap is one usage-missing call | chela#1003: the turn was priced at the active model |
| 2026-12-22 | vendor/MANIFEST.md, NOTICE, vendor/LICENSE-MIT-clawcode, vendor/claw-code-f77886a/BLOBS.sha, scripts/vendor-audit.sh, scripts/ci-fetch-upstreams.sh, .github/workflows/ci.yml | claw-code pin re-pointed from `f77886a7…` (on no public ref) to `6b5331576e8f2d2246205cc6587e22e3ea2fbd8e` (refs/heads/main of instructkr/claw-code); the claw-code fetch waiver removed and claw-code added to `VENDOR_AUDIT_REQUIRE_UPSTREAM` | chela#367: all 25 recorded blobs are byte-identical at the new pin, so no vendored file changed. Only the BLOBS.sha header line changed, so `EXPECTED_BLOBS_SHA256` must be updated to `77f4b9c62e64fdb8da4c60fd3afff565ff4c10b71df2eb2155fdd05179be205d` before merge (see vendor/MANIFEST.md F3) |
| 2026-12-23 | crates/chela-transport/src/lib.rs, crates/chela-tools/src/subagent.rs, crates/chela/src/main.rs | `subagent_progress` event: `{call_id, state: "running", tools, last_tool_kind, elapsed_secs}`, at most one per helper per 2 s, none after `subagent_end`, lossy. `last_tool_kind` is one of `read`, `search`, `edit`, `command`, `web`, `connector`, `other` (`tool_kind` is the only place a tool name is read; never a name, argument or path on the wire) | chela#65 item 8b: a client shows a live row for a running helper |
| 2026-12-23 | crates/chela-transport/src/lib.rs, crates/chela-transport/src/text.rs, crates/chela-tools/src/lib.rs, crates/chela/src/main.rs, bench/validate_stream.py | `tool_result` gains an optional `status`: `{code}` with `code` one of `ok`, `exit` (+ `exit`), `signal` (+ `signal`), `timeout`, `interrupted`, `blocked`, `error`. `ResultStatus::Timeout` splits a bash time limit from a user interrupt; `StreamObserver` takes the status from `on_tool_display` and a pending policy block. Fixed words and integers only; `output` and its redaction are unchanged | chela#394: a client had to parse `output` to tell exit 2 from a timeout from a policy refusal |

## chela#402 — OS trust store, CHELA_CA_BUNDLE, send-error cause (2026-12-23)

Every reqwest client now comes from `chela_rpc::tls::client_builder()`, which verifies servers with
the OS trust store (and `CHELA_CA_BUNDLE`), so a corporate TLS-intercepting proxy whose root CA is in
the system store no longer breaks every provider. `ApiError::Http` appends the cause to a send error.

| Date | File | Change | Why |
|---|---|---|---|
| 2026-12-23 | crates/chela-providers/src/error.rs | `ApiError::Http` Display renders through `chela_rpc::tls::render_send_error`; the prefix `http error: error sending request` is unchanged and the cause is only appended | chela#402: a certificate failure read as a bare `error sending request` |
| 2026-12-23 | crates/chela-providers/src/client.rs | `build_http_client` starts from `chela_rpc::tls::client_builder()`; one doc line | chela#402: OS trust store |

New direct dependencies (chela#402):
- `rustls` 0.23 (already in the tree via reqwest; same features as reqwest's `rustls-tls`, so no second crypto backend).
- `rustls-platform-verifier` 0.7.1 (new, MIT OR Apache-2.0). It adds its target crates to `Cargo.lock`: `security-framework` and `core-foundation` (macOS), `rustls-native-certs` and `openssl-probe` (Linux), `jni` and its Android helper, and a `windows-sys` reuse.
- `rcgen` 0.14 (dev only, new, MIT OR Apache-2.0), with `pem` and `yasna`. TLS tests mint a CA at run time.

`clippy.toml` (new) denies a bare `reqwest::Client::new`, `::builder`, `ClientBuilder::new` and `reqwest::get` (async only: `reqwest::blocking` is not compiled in, and `Client::default()` cannot be named in the config).

Trust decision: the platform verifier built with no extra roots decides whether the native store works; the bundled webpki roots are the fallback only when it does not and no `SSL_CERT_FILE` / `SSL_CERT_DIR` variable is present at all (then the verifier alone decides and a failure fails closed); `CHELA_CA_BUNDLE` is added on top and any failure discards the whole file. The rendered certificate error carries a fixed class word, never a name the peer presented.

| 2026-12-23 | crates/chela/src/mcp_cli.rs, docs/DESIGN.md, README.md | `chela mcp list --json --show-paths` (opt-in, JSON only) adds `command`, the stored command string, to stdio rows; `--show-paths` without `--json` or repeated is a usage error. Default JSON and text output are byte-identical | chela#381: a GUI client needs the full command path; the public-labels rule (chela#1333) still holds for default output |
| 2026-12-23 | crates/chela/src/self_test.rs, crates/chela/src/main.rs, docs/SELF-TEST.md, loc-budget.d/383-self-test-model.toml | `--self-test [--model ID] [--json]`: the requested model is resolved like a normal run and drives auth, runtime and the `/model` check; `--json` prints one `{ok, model, provider, reason, latency_ms}` line on stdout with fd 1 held at `/dev/null` during the run. `reason` is a fixed code, never message text | chela#383: chela-app tests each provider through the self-test; stderr contract and exit codes (0, 1, 10) unchanged, except that a bare run's credential check uses the resolved id (a `chela/`-prefixed `CHELA_MODEL` is checked against its own provider), and `--model` refuses `chatgpt-codex/` and `grok-sub/` (file-backed credentials under HOME) as `unsupported_model` |
| 2026-12-23 | crates/chela-transport/src/lib.rs, crates/chela-transport/src/plan_snapshot.rs, crates/chela-kernel/src/conversation.rs, crates/chela/src/main.rs, crates/chela/src/session_mode.rs | New `plan` event (schema 1): a full snapshot `{schema, revision, task, turn, steps[{id, title, status}], truncated?, replay?}`, `status` one of `pending`, `in_progress`, `done`, `failed`, `skipped`, at most 20 steps and 120 characters per title. `StreamObserver::on_task_state` derives it from the task plan and `report_phase` step; the emitter closes open steps before every `turn_end` and an accepted `attach_hello` re-emits the latest snapshot with `replay: true`. Titles are display-redacted then scrubbed to one plain line; nothing is emitted before `task_start` or between `turn_end` and the next `turn_start`; kernel `TurnObserver::on_task_phase_reopened` (default no-op) tells the stream observer a failed verification re-opened the phase | chela#34: a client shows the agent's plan as a step checklist. Statuses are inferred in this version; `tool_call.step_id` is not part of it |
| 2026-12-23 | crates/chela-transport/src/lib.rs, crates/chela-tools/src/bash_progress.rs, crates/chela-tools/src/bash.rs, crates/chela-tools/src/lib.rs, crates/chela-context/src/redactor.rs, crates/chela/src/main.rs, crates/chela/src/self_test.rs, docs/DESIGN.md, vendor/MANIFEST.md | `tool_progress {id, chunk}` event, opt-in `--include-tool-progress` (interactive only): the last 3 complete lines a running `bash` call wrote since the previous event, redacted, at most 1024 bytes and one per second per call. `capture_streams` takes an optional tap that only appends to a bounded buffer and, at most once a second, hands a copy to a worker thread. The worker builds the `bash` output document a clean exit would produce from both streams so far (`bash::progress_document`: the call's own redaction, the one serialisation, the wire's display redaction), reads the redacted `stdout`/`stderr` back out of it, and sends only complete lines behind a hold-back (`SecretRedactor::folded_overlap_start` and appended worst-case continuations, `PROBE_*`) that are the same in two consecutive snapshots; a line already sent that later redacts differently, an unreadable document, a 64 KiB line without a newline, 256 KiB of output or a panic stops the call's progress. The sink runs on the worker under a lock the tap's drop takes (at most 250 ms wait). `StreamingRedactor` (the `message_delta` path) is unchanged; `tool_result`, the timeout, output cap, interrupt and group kill are unchanged | chela#386: while a command runs there was nothing to show until `tool_result` (consumer: a live last-3-lines row). A per-stream or per-line redaction reads a different text than the final document and leaks what only the document masks (a multi-line quote, a `key: |` block, a zero-width `-----BEGIN`, a key block split over the streams) |
| 2026-12-23 | scripts/ci-integrity-guard.sh, ci/test-ci-integrity-guard.sh | `GUARDED_FILES` gains `.githooks/pre-commit`, `tools/local-gates.sh` and `tools/prepush-fast.sh` (the local readers of `ci/rust-toolchain.version`); a PR touching one now needs the `ci-change` label. New self-test cases: each path rejected unlabelled, accepted and named when labelled. No existing entry or check changed | chela#164 (Medium from #163 round 2): the readers of the toolchain pin were editable without the label |
| 2026-12-23 | crates/chela-context/src/store.rs, loc-budget.d/90-wal-busy-timeout.toml | `init_db` sets `busy_timeout` before `journal_mode=WAL`; the WAL switch retries SQLITE_BUSY and SQLITE_LOCKED only (at most 50 x 20 ms; the 5 s cap is checked between attempts and one attempt can wait the 5 s busy timeout, so the worst case is about 10 s), then fails as the new `StoreError::WalSwitch` (names the WAL switch, keeps the SQLite error as `source`, kind stays `Locked`); any other error is returned unchanged; `make_token` gets a per-process counter suffix so two threads in one nanosecond cannot mint the same session id. Other open paths already set `busy_timeout` and need no reorder. No schema change | chela#162 item 90: several threads first-opening a brand-new sessions.db failed with `database is locked` (SQLite skips the busy handler for the journal-mode change, so the order alone is not enough); the id collision surfaced as `UNIQUE constraint failed: sessions.id` once the lock was gone |
