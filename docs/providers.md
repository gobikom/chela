# Providers and models

## Signing in

- `chela login` stores a Claude subscription sign-in. It is used only with `--auth subscription`.
- `chela login codex` stores a ChatGPT Codex subscription sign-in, used by `chatgpt-codex/` models.
- `chela login grok` stores an xAI Grok subscription sign-in, used by `grok-sub/` models.
- Or skip signing in and set the API key of your provider as an environment variable (table below).

`chela login <claude|codex|grok> --json` emits NDJSON progress events with fixed failure codes for wrappers. `chela logout <claude|codex|grok> [--json]` clears chela's stored login again; a running session keeps its in-memory token until it exits.

`chela doctor` checks the setup: which providers are signed in, the model and config in use, and the next step if something is missing. It only reads, never prints a key or a token, and exits 0 when ready, 1 when not.

## Providers and model selection

chela routes by model-name prefix (`crates/chela-providers/src/provider.rs`,
`ProviderKind::detect`); no config file needed:

| Prefix | Provider | API key env | Base URL env (default) |
|---|---|---|---|
| `claude-`, (no match) | Anthropic | `ANTHROPIC_API_KEY` | `ANTHROPIC_BASE_URL` (`https://api.anthropic.com`) |
| `gpt-`, `o1-`, `o3-`, `o4-` | OpenAI | `OPENAI_API_KEY` | `OPENAI_BASE_URL` (`https://api.openai.com/v1`) |
| `glm-` | GLM (z.ai, OpenAI-compatible) | `GLM_API_KEY` | `GLM_BASE_URL` (`https://open.bigmodel.cn/api/paas/v4`) |
| `chatgpt-codex/` | ChatGPT Codex backend | file-based auth store | `CHATGPT_CODEX_BASE_URL` |
| `grok-sub/` | xAI Grok subscription | file-based auth store | `GROK_SUB_BASE_URL` |
| `deepseek-` | DeepSeek (OpenAI-compatible Chat Completions) | `DEEPSEEK_API_KEY` | `DEEPSEEK_BASE_URL` (`https://api.deepseek.com`) |
| `opencode/` | OpenCode gateway (OpenAI-compatible; the prefix is stripped on the wire) | `OPENCODE_API_KEY` | `OPENCODE_BASE_URL` (`https://opencode.ai/inference/openai/v1`) |

With an OpenAI API key, GPT-5.4 and later use Responses on OpenAI’s default base URL; other OpenAI requests use Chat Completions. As with ChatGPT login, chela does not send reasoning items back.

DeepSeek models (and `opencode/deepseek-*`) run with `thinking: {"type": "enabled"}`: each
assistant turn's `reasoning_content` is kept with the message and sent back on every later
request, as DeepSeek requires on tool loops. Reasoning is never printed, and never sent to other
providers. Only the current tool loop (after the last user prompt; notices, steers, plan notes
and PostCompact output that chela injects mid-turn do not end it) carries its stored reasoning;
earlier assistant turns are sent with an empty `reasoning_content`, which DeepSeek accepts.
The local token estimate counts reasoning only for these models. A session saved with
reasoning cannot be loaded by a chela from before this feature (`unsupported block type:
reasoning`): it starts a fresh session and leaves the old one on disk, or refuses `--resume`
if the session holds a goal. Their reasoning effort is left at the API default. Both are metered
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

Cost/context accounting per model family lives in
`crates/chela-context/src/usage.rs` — `glm-5.3` is priced at the 5.x tier
($1.40/$4.40 per M, cache $1.40/$0.26; seeded at glm-5.2 rates pending official
z.ai pricing) and all `glm-*` models report the 1M context window.

When a provider error line reads `<provider> returned <status>: <body>` and the body is a JSON
object with a message (`error.message`, `detail` or `message`), the terminal and the `error`
event show that message in place of the body (`codex returned 400 Bad Request: <message>`): the
first 300 characters, then `…` if it is longer. The message is taken from the line after it was
masked, so it shows nothing the whole line did not show; a cut that falls in a `[REDACTED:…]`
mark keeps the mark whole, then ` …`. The line is shown whole, as before, when the body is not
such JSON (plain text, HTML, a body cut short at 64 KiB) or when the message's own string is
spelled with JSON escapes (`\"`, `\n`, `\u…`). The line is masked once for the credential scrub,
the registered-secret redaction and the JSON-escaped spelling (`sk\u002dant…`, a key split by an
escaped zero-width space, a registered value written as `\u…` escapes), with the JSON reading
used wherever a raw provider body reaches a display sink: the error event and terminal line, the
renderer's error line, provider retry/fallback and login diagnostics, the `--result` error
summary and the framed session error event. The terminal line shows the same text as the
`error` event. Both are checked against the text the release before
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

### Reasoning effort and verbosity

These apply to `chatgpt-codex/` models and to OpenAI models on Responses. They are never sent
to Grok or on Chat Completions.

| Variable | Values |
|---|---|
| `CHELA_REASONING_EFFORT` | `low`, `medium`, `high`, `xhigh`, `max`, `default` |
| `CHELA_VERBOSITY` | `low`, `medium`, `high`, `default` |

Unset, model ids starting `gpt-6.1-` or `gpt-6.2-` get effort `low` and verbosity `low`: the
Codex CLI defaults, which take less time and fewer output tokens. Every other model gets neither
field, so the API default applies. `default` leaves the field out for any model. A set value is
sent for every such model; not every model accepts every value. Any other value is an error and
no request is sent. chela reads them when it builds the client, so they stay the same for the
session (a change would lose the prompt cache), and chela sub-agents inherit them.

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
