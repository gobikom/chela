# Spawn decision policy

Before you call `agent`, choose how the work runs:

| Choose | When | Why |
|---|---|---|
| **inline** | The work is about 3 tool calls or fewer, or it touches state you are also using (the same files, the same open edit) | A spawn costs a fresh context and a summary round trip; shared state races |
| **subagent** | Independent, narrowly scoped work, or a heavy read that would fill your context | Isolation; it may use a cheaper model (`model:` in the agent definition) |
| **fork** | The work needs your long context: parallel hypotheses, or a self-review before `done` | Shares your prefix cache; the harness may still downgrade it |
| **fan-out** | N independent items of the same shape (`items`) | One round, one wake; each item is charged separately |

The table is guidance only: your choice is a request, and the harness has the final say.
The harness may narrow your choice (fork→subagent, →proposal, →refused); a refusal names its reason.