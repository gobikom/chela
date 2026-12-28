# Orchestrate acceptance

## Approved PRD amendments and sampled evidence

Items 1–5 and 7–11 are **amended (approved 2026-12-20, see [#219](https://github.com/gobikom/chela/issues/219))**. Approval records the revised scope; it does not close the linked follow-ups.

1. `--issues` intake is built as team-only by default ([Issue intake](orchestrate.md#issue-intake)); there is no other tracker intake. Tracked in [#253](https://github.com/gobikom/chela/issues/253).
2. Restart is verified by a fresh-process report that joins task, dispatch, budget observation and mail rows by dispatch id (`orchestrate_report_restart_x7_contract`, `orchestrate_report_mail_absent_on_old_store`). The mail join reads the `mail_dispatch` side table, written in the same transaction as the mail row; bodies and dedupe keys are never read. Producers are the supervisor nudge and `--mail-to` on `chela orchestrate` and `chela supervisor run`; without them a batch reports `mail: 0 rows joined`. Bridge: [#266](https://github.com/gobikom/chela/issues/266); join scope: [#254](https://github.com/gobikom/chela/issues/254).
3. The worker catalog is under `$HOME/.chela`, not `$CHELA_HOME`.
4. Compaction belongs to P6 conversation tests; the orchestrate loop has no conversation to compact.
5. Path tracing is Linux/`strace` only. Inherited exceptions include a native child's `models.lastgood.yaml`, the default `agents_dir`, and the foreign child's non-isolated HOME. Linux evidence was captured on 2026-12-21 (see [Acceptance index](#acceptance-index)); history in [#250](https://github.com/gobikom/chela/issues/250).
6. **Not an amendment.** B3 observed the native irreversible gate-wait branch: the loopback fixture reaches a gate wait (exit `7`), then denial and resume fail the task (exit `1`) without another dispatch. It does not prove approval across native configurations.
7. There is no CLI recovery for `stuck`; `chela tasks cancel` ([#255](https://github.com/gobikom/chela/issues/255)) cancels a stuck task but does not retry it.
8. Concurrent drivers of one batch are unsupported, not rejected. Follow-up: [#256](https://github.com/gobikom/chela/issues/256).
9. Worker binding uses dispatch history only; catalog edits affect undispatched work.
10. Custom-gate wiring is built as an operator rule file ([Operator gate file](orchestrate.md#operator-gate-file)) and I3 composition is re-proven through `chela orchestrate` (`orchestrate_gate_*`). Orchestrate is the root of the chain (`chain` is `[]`); nested supervised trees and parent-supplied gates remain unsupported. Tracked in [#257](https://github.com/gobikom/chela/issues/257).
11. I5 is inherited only; mail is a notification channel, not task state.

Other limits: no task-follow mode, per-task worktrees, or `tasks submit`. `chela supervisor run` has no `--max-parallel`.
Duplicate keys inside `caps` keep the last value, as in dispatch. Reported budget observations
are best effort and unavailable inside the foreign harness.

## Acceptance index

Inherited tests below are pinned to `9317fb174ea78f58d0c15607816b8eebba3c58b6` (P7-a).
The index reflects the scope **amended (approved 2026-12-20, see [#219](https://github.com/gobikom/chela/issues/219))**.
The process tests sample behavior; this is not a full I1–I6 acceptance claim.

| Area | Evidence |
| --- | --- |
| I1 | `orchestrate_acceptance_five_tasks_kill_restart`: five inert tasks, with SIGKILL and reclaim/re-lease of task 3; one terminal transition per task. `orchestrate_report_restart_x7_contract` is the amended restart test (task, dispatch, budget and mail joined in a fresh process). |
| I2 | `p4c3_t6_paid_budget_config_refuses_exec_claude`, `p4c3_t7_host_policy_paid_budget_refuses_exec_claude`, `p4c3_t8_budget_env_key_refuses_exec_claude`, `p4c3_t9_confinement_required_refuses_exec_claude`, `p4c3_t15_config_task_budget_usd_refuses_exec_claude`, `p4c3_t16_config_budget_max_output_tokens_refuses_exec_claude`; capability tests `p4c1_t5_foreign_restricted_tools_narrowed`, `p4c1_t16_narrow_tools_call_refuses_foreign`, `p4c1_t18_foreign_run_budget_env_refused`. |
| I3 | `t03_one_deny_wins`, `t04_deny_beats_need_human`, `t05_need_human_beats_allow`, `t06_error_is_deny_with_gate_id`, `t07_panic_is_deny_and_does_not_unwind`, `p5b_t9_panicking_gate_refuses`; the separate conversation approval timeout is covered by `an_undecided_plan_times_out_unapproved`. `gate_wait_exit_7`, `deny_resume_terminal_no_relaunch`, `approve_resume_done_with_grant` use an injected worker. `orchestrate_acceptance_native` is the separate B3 loopback sample of the gate-wait branch (item 6, not an amendment). P5-d is merged separately from the P7-a evidence pin; custom-gate wiring and I3 composition through the CLI: `orchestrate_gate_dispatch_deny_refuses_before_spawn`, `orchestrate_gate_most_restrictive_rule_wins`, `orchestrate_gate_accept_need_human_waits_then_approve_resumes`, `orchestrate_gate_native_deny_rule_restricts_beyond_default`, `orchestrate_gate_native_allow_rule_cannot_relax_irreversible`, `orchestrate_gate_file_refusals_leave_no_trace` (item 10, [#257](https://github.com/gobikom/chela/issues/257)); nested parent chains stay unsupported. |
| I4 | `orchestrate_acceptance_five_tasks_kill_restart` checks absence of legacy roots in a fresh sandbox. `orchestrate_acceptance_trace` is a manual Linux check requiring `strace`; Linux evidence was captured on 2026-12-21 at v1.59.0 (`5cde1f3`) and passes (trace block below). The static guard is `crates/chela/tests/i4_no_legacy_coupling.rs`. |
| I5 | Inherited: `mail_dispatch_table_installed_idempotently` (the `mail_messages` SQL is unchanged by the side table), `send_with_dispatch_stamps_side_row_in_same_txn`, `send_duplicate_reuses`, `crash_points`, `b10_failed_turn_no_ack_then_next_turn_delivers`, `b31_b32_b33_compaction_drop_or_keep`. |
| I6 | `orchestrate_scope_line_and_labels`, `orchestrate_quiet_keeps_scope`, `dispatch_started_records_worker_kind`, `dispatch_started_records_worker_label`. Labels describe selected workers; scope messages do not prove every tool call is gated. |
| P6 compaction/digest | Inherited: `shadow_payload_carries_sanitized_digest`, `shadow_request_and_session_identical_to_off`, `digest_error_does_not_block_compaction`, `held_write_lock_does_not_stall_digest_or_compaction`, `on_appends_framed_digest_block_to_request_tail`. No forced compaction in P7. |

Run the manual trace on Linux with `strace` on `PATH`:

```sh
CHELA_TRACE_DUMP=/abs/path/trace.txt cargo test -p chela --test orchestrate_cli orchestrate_acceptance_trace -- --ignored --exact
```

The test is ignored by default on every platform; an explicit run fails if its
prerequisites are missing. P5-d (`55cc87c8`) is the merged main parent, separate from
the P7-a evidence pin above.

Linux evidence (chela#250 item 3), captured on 2026-12-21 at v1.59.0 (`5cde1f3`) on Linux 6.8
x86_64 with strace 6.8: the test passes (1 passed, 2.35s). `CHELA_TRACE_DUMP` wrote 49 sorted
paths, summarized here with the random temp dir as `<tmp>` and the process id as `<pid>`:

```text
<tmp>/batch.json
<tmp>/chela-home/{config.json,sessions.db,sessions.db-journal,sessions.db-shm,sessions.db-wal}
<tmp>/chela-home/orchestrate-locks/<hash>-rel.lock
<tmp>/home/.chela/config.toml
<tmp>/{spawned,stub}
<tmp>/tmp/chela-subagent-<pid>-{0..4}/{prompt.md,stderr.log,stdout.log}
```

The other paths are outside the sandbox: `/dev/null`, `/dev/urandom`,
`/etc/ld.so.cache`, `/etc/ld.so.preload`, `libc.so.6`, `libgcc_s.so.1` and `libm.so.6` under
`/lib/x86_64-linux-gnu`, `/proc/self/{cgroup,fd,maps}`, the cgroup `cpu.max` reads
(`/sys/fs/cgroup/cpu.max`, `/sys/fs/cgroup/user.slice/cpu.max`,
`/sys/fs/cgroup/user.slice/user-1000.slice/cpu.max` and
`.../user-1000.slice/<session>.scope/cpu.max`), `/tmp` itself, and `.`.

Observation: in this run every path outside system locations (`/dev`, `/etc`, `/lib`, `/proc`,
`/sys`, `/tmp` itself and `.`) is under the test's own temp dir. The dump records each traced
call's first path argument only, so it does not separate reads from writes. The list is the
paths the traced process tree opened or touched in one run, not a proof for other inputs.

Relevant merges on that base: P2 `d589b12` (dedupe), `a22708c` (drain/compaction),
`ca7fc1d` (child mail); P4 `1f8847b` (admission), `4120be1` (exec worker), `30f725a`
(foreign supervisor), `9a240f9` (legacy-root isolation); P5 `14d6cea` (composition),
`3690b3a` (supervisor gates), `035748e` (human verdict), `69f95ed` (irreversible gate),
`2e46bcb` (report/block), `92cd5ee` (exact-command grant); P6 `e64d496` (digest),
`82936af` (compaction), `d6fd50e` (prompt digest), `d81b3f8` (ledger watch).
