# Paid API budget

Chela reserves an estimate before each metered API send. A call is unmetered only
when the provider is Anthropic, the token starts with `sk-ant-oat` (OAuth), and the
base URL is the default `https://api.anthropic.com` (a trailing `/` is ignored).
Every other bearer reserves against the ledger, including gateway tokens via
`ANTHROPIC_AUTH_TOKEN` and OAuth tokens pointed at a proxy. Models with unknown
pricing are refused. Keep a separate workspace spend limit in the
provider console as a last line of defence (L3).

## Configuration

| Key in `config.json` | Environment | Meaning |
| --- | --- | --- |
| `paid_budget_usd_per_period` | `CHELA_PAID_BUDGET_USD_PER_PERIOD` | Host period cap in USD; unset disables the guard. |
| `paid_budget_period` | `CHELA_PAID_BUDGET_PERIOD` | Only `month` is accepted. The period rolls over at midnight on the first in Asia/Bangkok (UTC+07:00). |
| `task_budget_usd` | `CHELA_TASK_BUDGET_USD` | Optional per-task cap when the host guard is enabled; always enforced. |
| `paid_budget_warn_percent` | `CHELA_PAID_BUDGET_WARN_PERCENT` | Non-empty array of integer percentages from 1 to 100, sorted and deduplicated; default `[50,80,95]`. Each threshold warns once per host period. |
| `paid_budget_mode` | `CHELA_PAID_BUDGET_MODE` | `enforce` (default) or `warn` (shadow mode). Empty or unknown mode values are errors. |

A cap is read as the decimal written, floored at six places ($2.01 is 2,010,000
micro-USD); a negative, non-finite or overflowing value is an error. The value is parsed
to a 64-bit float first, so a cap is floored exactly when written with at most 15
significant digits; a longer literal is rounded by that parse (`2.0099999999999999`
reads as `2.01`).

The shared ledger is `$HOME/.chela/budget.db`, independent of `CHELA_HOME`.
Put fleet policy in `$HOME/.chela/config.toml`, for example:

```toml
[paid_budget]
paid_budget_usd_per_period = 100
paid_budget_warn_percent = [50, 80, 95]
paid_budget_mode = "enforce"
```

Profile and environment caps can lower, but not raise, the host cap. If the host
file sets a cap, its warning thresholds and mode (including their defaults) are
authoritative; a host `paid_budget_mode` alone also overrides the local mode.
Without a host cap or host mode, the profile or environment mode decides: a local
`warn` runs the period cap in shadow mode and nothing is refused for the period
cap. On a shared host, set the cap in `$HOME/.chela/config.toml` to keep
enforcement on. Keep the host policy and ledger outside model-writable roots.
A dangling host config symlink is an error. `HOME` must be set, non-empty and
absolute even when `CHELA_HOME` is set; there is no passwd fallback.

On Unix the ledger open is hardened. A symlinked `$HOME/.chela` leaf or
`budget.db` is refused, failing closed while a host cap is active (workaround:
make `.chela` a real directory). A new directory is created 0700 and a new db
0600; an existing directory is never chmodded, and a db with group or other
permissions is tightened to 0600.

## Subagent task budget

With a task cap (`task_budget_usd` together with `paid_budget_usd_per_period`), every
subagent the agent tool starts is carved a share of what remains of the parent's task
allowance, and the parent and its children share that one task cap.

| Key in `config.json` | Meaning |
| --- | --- |
| `subagent_budget_share` | Share of the remaining task allowance carved for each child. Default `0.25`. Above `1` is clamped to `1` with one warning; `0`, a negative value or a non-number is a config error. |

- **The carve.** At admission the child gets `floor(remaining x share)` micro-USD, at
  least one micro while anything remains. With nothing remaining the spawn is refused
  (`task budget exhausted`, remedy: raise `task_budget_usd` or end the task). A carve is
  held from admission; if the child does not start, it is refunded and the error says so.
- **`CHELA_TASK_BUDGET_USD` in a child** is the carve, written by the parent as a plain
  decimal USD. A caller or agent definition cannot set it. The child enforces it as its own
  task cap at admission; like any task cap, a call already in flight can settle above its
  estimate, so a child can overrun its carve by that difference, and the host period cap
  still applies. Without a wired budget the parent's own value is passed through; with a
  wired budget and no task cap the key is removed.
- **Without `paid_budget_usd_per_period`** no task guard exists: a `task_budget_usd` alone
  caps neither the session nor its subagents, and startup prints one warning saying so.
- **Task reset.** When a task ends, its budget resets at once. Children not yet started or
  still running keep their carves reserved: the next task's allowance is the cap less those
  reserves. A held reserve is freed only when its child is confirmed reaped; a leaked
  reserve (a child not confirmed reaped) stays held until the process exits. One stderr
  line and a `budget_reset_kept_live_reserve` note say how much stays held. A reset never erases spend made after it, and never fails.
  A conversation reset resets every model client first; only if all succeed is the task
  budget reset, so a client failure leaves the budget unchanged.
- `ProactiveBudget.max_usd` (the proactive session budget) is a different budget and is not
  carved.

## Reading the ledger

Run `chela usage budget` to see the current period without creating or updating
the ledger. Amounts are USD, with six decimals.

- **Settled** is the charged amount, including expired reservations conservatively
  charged at their estimate.
- **Reserved live** is the total estimate of in-flight reservations that have not
  expired. Reservations with unknown billing retain their estimated charge.
- **Remaining** is the cap less settled and live reserved amounts, floored at zero.
- **Warnings emitted** lists the thresholds already claimed for this period.

Cache-read share is `cache_read / (input + cache_read + cache_write)`. This is a
token ratio, not a dollar ratio.

## Refusals and shadow mode

- `paid_budget_exhausted`: the next estimate would exceed the host period cap.
- `task_budget_exhausted`: the next estimate would exceed the task cap.
- `credits_exhausted`: the provider rejected the call for lack of credit. Chela
  does not retry it automatically or switch providers. A child reporting this
  structured stop also stops the parent turn. In interactive mode, restore
  billing and use `/retry`; a billing-blocked prompt without task state takes
  priority over older saved failures.
- `paid_budget_unavailable`: the ledger or its inputs could not be used. Messages
  include `missing estimate input: …`, `ledger path refused: …` for an unsafe
  ledger path (a symlinked leaf), and `ledger unavailable: …` for an I/O failure,
  naming the failing step and I/O error kind (for example no storage space or a
  read-only filesystem). When a retry follows an earlier refused or
  failed attempt, the message ends with `; previous attempt: …`.
- A settlement that matches no live reservation, or that fails, is logged to
  stderr and events as `paid_budget_settle`. The reservation stays charged at its
  estimate; an unsettled one becomes final spend at its estimate when its one-hour TTL expires.
- After a credit stop, calls of the same batch that had already run keep their own
  result text; only calls that never ran read "not started".
- A background-agent panic, or a `dispatch_all` worker panic, stops the parent turn
  with `child_credit_status_unknown`. An unreadable child `result.json` is logged
  with its path and error kind.

In `warn` mode, a would-be period-cap refusal is logged to stderr and events, and
the request is reserved and sent. The task cap still refuses over-cap calls.
Start with one week in `warn`, reconcile the ledger against the provider console,
then switch to `enforce`. To roll back the guard, unset
`paid_budget_usd_per_period` in host, profile, and environment configuration.

## Baseline and known gaps

The 2026-12-03 measurement recorded in [the #1242 discussion](https://github.com/gobikom/chela/issues/1242) put cache-read share at **93–99%**:
volume, not cache misses, was the main driver. No paid benchmark was run for E3.

gpt-6.1-terra and gpt-6.2-sol prompts over 272,000 tokens are priced at 2x input and
cache rates and 1.5x output for the whole request (vendor pages, read 2026-12-09 and
2027-01-02). The estimate
uses the same tier once the request body plus 256 bytes exceeds 272,000, which is
conservative: bytes are at least tokens, so a 272 KB to 1 MB request may reserve
up to 2x its true tier.

Outside the DeepSeek and OpenCode exception below, a response is a credit refusal
(`credits_exhausted`) only when all of these hold: the HTTP status is 400 or 402;
the body is not JSON with an `error.type` other than `invalid_request_error` or
`billing_error` (a non-JSON body, or a body with no `error.type`, passes this
condition and does not make it a refusal by itself); and the message or the body
contains the case-insensitive substring `credit balance is too low`. For example,
an Anthropic 400 with the plain-text body `prompt is too long` is not a refusal and
gets no warning.

When the status is 400 or 402, the body contains the substring `credit balance is
too low`, and the body is JSON whose `error.type` is not `invalid_request_error` or
`billing_error`, the response is not treated as `credits_exhausted`, and chela logs
one stderr warning that prints the type. The type is printed only when it is a
short identifier (1 to 64 bytes, each an ASCII letter, ASCII digit, `_`, `.` or `-`);
anything else, including a non-string type, prints as `<non-identifier>`. For
example, the types `bad type` and `é` are printed as `<non-identifier>`.

The exception is an HTTP 402 from DeepSeek or OpenCode: for those two providers the
status alone is a credit refusal, so a 402 is never demoted and never logged this
way.

A credential reload rebuilds the Anthropic client and does not reinstall the
paid-send guard, so a reload that changes the auth kind is not re-evaluated.

OpenAI HTTP 429 `insufficient_quota` remains tracked in #1272. The ledger stores
a process ID, not an agent or task ID; it cannot break down spend by agent or task.
Threshold warnings are claimed in the ledger transaction before they are emitted
on stderr and as an event. A crash or lost delivery after commit can leave the
warning unseen; it will not be emitted again that period.
