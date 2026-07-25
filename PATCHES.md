# PATCHES.md — vendored-code modification log

Format: `YYYY-MM-DD | file | change | why`
Monthly upstream-diff reviews are logged here even when nothing is cherry-picked.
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

### Placement deviation (approved)

| Date | Deviation | Why |
|---|---|---|
| 2026-07-25 | The extraction map placed `json.rs` and `usage.rs` in **chela-kernel** and `session.rs` in **chela-context**. All three instead live in **chela-context**, with chela-kernel depending on it and re-exporting `session`/`usage` | The mapped split is not expressible in Rust. Upstream `session.rs` imports `usage::TokenUsage` and `usage.rs` imports `session::Session` (mutual recursion, legal inside one upstream crate); `session.rs` also renders via `json`. Splitting them across two crates is a dependency cycle in either direction. Moving the shared leaf types down into a base layer is the standard fix and keeps the vendored files byte-identical apart from the modifications logged above; the rejected alternative — splitting `TokenUsage`/`JsonValue` out of their files to match the map literally — means permanent surgery on vendored code and a harder re-vendor at the next pin bump. Ruled APPROVED by PSak (L2) 2026-07-25; the approved plan has since been amended to match |

### Licence handling

| Date | Action | Why |
|---|---|---|
| 2026-07-25 | NOTICE corrected: claw-code is **MIT**, not MIT/Apache-2.0. Added `vendor/LICENSE-MIT-clawcode` with the standard MIT text attributed to the claw-code upstream | Verified at the pin: `rust/Cargo.toml` `[workspace.package]` declares `license = "MIT"`, and `git ls-tree -r f77886a` finds no LICENSE/NOTICE/COPYING file anywhere in the tree. Asserting a dual licence the upstream never granted is a legal-accuracy problem, not a docs nit. MIT requires the licence text to accompany substantial portions and upstream ships none, so chela preserves it conservatively on upstream's behalf. thclaws genuinely ships both texts and keeps MIT OR Apache-2.0. **Upstream compliance gap** — claw-code shipping MIT code with no licence file — is recorded in `vendor/MANIFEST.md`; filing an upstream issue is a นุด decision and deliberately not an M1 blocker |
