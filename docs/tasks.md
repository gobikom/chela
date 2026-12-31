# Task ledger view

```bash
chela tasks list [--status S] [--batch B] [--queue Q] [--limit 1..1000] [--all-cwd] [--json]
chela tasks show <id> [--all-cwd] [--json]
chela tasks cancel <id> [--reason TEXT] [--actor NAME] [--force] [--all-cwd]
chela tasks retry <id> [--reason TEXT] [--all-cwd]
```

`chela tasks list` and `chela tasks show` read the task ledger in `sessions.db` read-only
(never create, write or lock it). `list` prints `id status attempt/max batch dedupe_key age`, newest first (default 50);
`show` adds the spec, the result and the events. Only tasks submitted from this directory
(canonical path) are visible unless `--all-cwd`. A lease token or an event payload is never
printed, and every printed string goes through the display redactor. The one exception is
`gate_request` in `show --json`, present only while the task is blocked on a request a
supervisor gate asked a human about: `point` (`dispatch`, `accept` or `irreversible`),
`dispatch_id`, `reason` and `by` (the rule's reason and the gate that asked) and `repeat`;
an irreversible request adds `tool`, `action`, `command`, `approvable` and either
`command_sha256` (the full digest, only when approvable) or `unapprovable_reason`. These are a
fixed list of fields of that one ledger row, each string through the redactor, and nothing
else of the payload; a field that is missing or not text is `null`. `approvable` is what
`tasks approve` itself would answer, so a command the redactor would change is shown changed,
with `approvable: false` and no digest. A request whose recorded human verdict is not an allow
(a deny whose re-queue failed) also has `approvable: false` and no digest. A store without a
ledger prints `no task ledger in <path>` on stderr: exit 0 for `list` (which also prints `no task ledger`
on stdout in text mode, `[]` with `--json`), 1 for `show`.
Any other failure (unreadable cwd, half-present ledger, a read or write error) exits non-zero
with the failing step and its redacted cause on stderr.

`chela tasks approve <id> [--actor NAME] [--all-cwd] [--repeat] [--expect-request ID [--expect-sha SHA256] [--expect-point POINT]]` and `chela tasks deny <id> [--reason TEXT]
[--actor NAME] [--all-cwd]` open the store read-write (no schema creation) and act on a task
blocked at a gate point (`awaiting_approval:gate:<point>:<dispatch_id>`, where `<point>`
is `dispatch`, `accept`, or `irreversible`). They record one human `gate_decision` ledger event
(idempotency key `gate:human:<point>:<blocked dispatch id>`, actor/reason sanitized and
capped at 200 bytes, both the reason and the actor passed through the display redactor,
actor defaulting to `$USER` then `operator`) and re-queue the task. The task must belong to the current canonical
cwd unless `--all-cwd` is given, as for `show`. The first verdict wins: a later contrary
verdict is refused (exit 1, no write) and does not re-queue the task; repeating the same
verdict is idempotent (`already re-queued`). The blocked-state check and `unblock` are
separate statements (no wrapping transaction): `unblock` itself is guarded on `blocked`, and
the supervisor checks that Dispatch and Accept approvals name the dispatch ID of the latest
block across all gate points. Irreversible approvals match the latest Irreversible block:
a later Dispatch block does not supersede them. A Dispatch approval lets the worker launch.
Accept approval resolves only the result saved for the approved dispatch, without launching
another worker. An older Accept block with no saved result cannot approve a rerun's result.
Resolving a saved Accept result uses no attempt (it is given back as `unblock` does, so a resolved task may show the given-back attempt), so if the lease is lost before the terminal write, the task re-queues and the next lease finishes the same saved result instead of failing it `lease_exhausted`. A resolution whose terminal write keeps failing is retried after each lease expiry, with no worker launch, until it commits or the task is cancelled (`chela tasks cancel`).
A denial of the latest gate block fails the task
with `gate_denied:human:<reason>` without launching a worker. Any other status or blocked
reason is refused with no write. Irreversible approval authorizes one exact command in a later dispatch.

`approve --expect-request <dispatch_id>` approves only the request that was read: the value
is the `dispatch_id` of `gate_request` (32 lowercase hex characters), and an irreversible
request also needs `--expect-sha <command_sha256>` (64 lowercase hex characters). When the task is by now
blocked on another request (another dispatch id, or another digest), queued after another one, or no longer
blocked when the event is to be written, the command refuses: it prints
`the request changed; read it again with chela tasks show <id>` and exits 1. Three refusals
are about the request that was named, so reading it again would not help, and each has its own
line (exit 1): an irreversible request named without a digest prints `an irreversible request
needs --expect-sha <digest from chela tasks show <id> --json>`; a digest given for a `dispatch`
or `accept` request prints `--expect-sha applies to an irreversible request; this one is
<point>`; and a request that is not approvable prints `irreversible request not approvable:
<reason>`, as without the flags. Every one of these refusals writes nothing and leaves the
task as it is. The values are compared with the ones the human event is written from,
and with these flags the event and the re-queue are each written only while the task is still
blocked with the reason that was read, checked inside the write's own transaction; without
the flags `approve` works as before. The event and the re-queue are two transactions. If the
task moves on between them, the allow for the named request is in the ledger (written by this
command, or found already recorded) but the task is not re-queued, and the command prints
`approved the named request, but the task had already moved on; nothing was re-queued — read
it again with chela tasks show <id>` and exits 1: the exit code is the same as the refusal's,
the line tells them apart. A ledger error at the re-queue (`could not unblock the task: …`, for
example a live lease) leaves the recorded verdict in place as well, and the line says so. An
error before that, while the verdict is written (`could not record the human verdict: …`), writes
nothing and exits 1. A `dispatch` block and an
`accept` block can have the same dispatch id: `--expect-point <point>` (`dispatch`, `accept` or
`irreversible`, the `point` of `gate_request`; only with `--expect-request`) names the point too,
and a task blocked at another point by then is the same refusal (`the request changed`). The flags
are refused on `deny` and `cancel`, and a value of another shape is a usage error. Repeating them after the same request was approved answers
`already re-queued`; there `--expect-sha` is also compared with the digest of the recorded
allow, and another digest is the refusal. The answer to a repeated approve with `--expect-request`
depends on when it runs: `already re-queued` (exit 0) while the task waits in the queue after the
approval, also when another command queued it at the same moment, and a line with exit 1 while a
worker has the task, after it finished, or when it is blocked on another request. Without the
flags, a task blocked on another request has that new request approved.

`chela tasks cancel <id>` recovers a task stuck in a non-terminal state. It records one
`X -> cancelled` ledger transition with its event (actor `human:<actor>`, defaulting as for
`approve`; the sanitized, redacted `--reason`, default `cancelled by human`, is also the task's
`reason`). `queued` and `blocked` tasks are always cancellable. A `leased` or `running` task is
cancelled only when its lease has expired, or with `--force` (a lease with no recorded expiry
also needs `--force`); a live lease is refused with exit 1 and no write. A forced cancel does
not kill the worker: the supervisor sees the lost lease at its next heartbeat or completion,
cancels the worker and discards its result. `done` and `failed` tasks are refused (exit 1);
cancelling a `cancelled` task is a no-op (exit 0). The same cwd scope as `approve` applies.
The liveness check is part of the cancel's own SQL statement, so a heartbeat or re-lease in
between cannot turn it into a forced cancel; the loser of a concurrent double cancel reports
`already cancelled` and exits 0. Usage errors exit 10 like the other `tasks` commands.

`chela tasks retry <id> [--reason TEXT]` requeues only `failed` or `cancelled` tasks. It uses
cancel's cwd scope (`--all-cwd` opts out) and records the human actor and reason (default
`retried by human`). It resets the attempt counter and clears the old reason and result, but
keeps the task's batch, sandbox and budget settings. The task starts again from the beginning,
with fresh approvals, so work it already did may be done twice. The irreversible block limit
also starts again at zero for the new cycle. For a batch, rerun the same
`chela orchestrate --batch FILE` command.

ภาษาไทย — `chela tasks list` และ `show` อ่าน task ledger ใน `sessions.db` แบบอ่านอย่างเดียว (ไม่สร้าง ไม่เขียน
ไม่ล็อก) `list` แสดงงานละบรรทัด ใหม่สุดก่อน (ค่าเริ่มต้น 50) `show` เพิ่ม spec ผลลัพธ์ และ event
เห็นเฉพาะงานที่ส่งจากไดเรกทอรีนี้เว้นแต่ใส่ `--all-cwd` ไม่พิมพ์ lease token หรือ payload ของ event
และทุกข้อความผ่านตัวกรองแสดงผล ถ้ายังไม่มี ledger จะพิมพ์ `no task ledger in <path>` ทาง stderr แล้วจบด้วย
รหัส 0 สำหรับ `list` (โหมดข้อความพิมพ์ `no task ledger` ทาง stdout ด้วย) และ 1 สำหรับ `show` ความล้มเหลวอื่น (อ่าน cwd ไม่ได้, ledger ไม่ครบ, อ่าน/เขียนผิดพลาด)
จบด้วยรหัสไม่เป็นศูนย์ และพิมพ์ขั้นตอนที่ล้มเหลวพร้อมสาเหตุ (ผ่านตัวกรอง) ทาง stderr
ส่วน `approve`/`deny` เปิด store แบบอ่าน-เขียน (ไม่สร้าง schema) เขียนหนึ่ง human `gate_decision` event
กับหนึ่ง transition `blocked` เป็น `queued` โดยมีขอบเขต cwd เดียวกับ `show` เว้นแต่ใส่ `--all-cwd`
verdict แรกชนะ verdict ที่ขัดแย้งถูกปฏิเสธโดยไม่เขียนอะไร reason ผ่านตัวกรองแสดงผลก่อนบันทึก
และการตรวจสถานะ blocked กับการ `unblock` เป็นคนละคำสั่ง (ไม่มี transaction ครอบ) โดย `unblock`
ถูกตรวจ `blocked` เอง ใช้ได้กับ gate `dispatch`, `accept` และ `irreversible` โดยการอนุมัติต้องระบุ dispatch id
ของ block ล่าสุดจากทุก gate สำหรับ Dispatch และ Accept ส่วน Irreversible ใช้ block ล่าสุดของ gate นั้น
เช่น Dispatch block ที่มาทีหลังไม่ลบล้างการอนุมัติ Irreversible การอนุมัติ Accept ใช้ได้เฉพาะผลที่บันทึกไว้
ของ dispatch ที่อนุมัติโดยไม่รัน worker ซ้ำ การปฏิเสธ block ล่าสุดทำให้งานล้มเหลวโดยไม่เปิด worker
การ resolve ผล Accept ที่บันทึกไว้ไม่ใช้ attempt (คืน attempt แบบเดียวกับ `unblock` จึงอาจเห็น attempt ที่คืนแล้วในงานที่ resolve เสร็จ) ถ้า lease หลุดก่อนเขียนสถานะสุดท้าย งานจะกลับเข้าคิวและ lease ถัดไปจบด้วยผลเดิมแทนการล้มเหลวเป็น `lease_exhausted` ถ้าการเขียนสถานะสุดท้ายยังล้มเหลวต่อเนื่อง จะลองใหม่ทุกครั้งที่ lease หมดอายุ (ไม่เปิด worker) จนสำเร็จหรือถูก `chela tasks cancel`
ส่วน `cancel` ยกเลิกงานที่ค้างอยู่: `queued`/`blocked` ยกเลิกได้เสมอ ส่วน `leased`/`running` ต้อง lease หมดอายุแล้วหรือใส่ `--force` (บันทึกเป็น event โดยมี actor `human:<actor>`)

## `ledger_watch` (`off` | `on`)

`"ledger_watch": "off" | "on"` in `config.json`, or `CHELA_LEDGER_WATCH` (the env wins; an
empty value in either place means unset). The default is `off`: no watch thread is spawned and
the session is unchanged. In a `--proactive` session with a session store and no startup soft STOP,
`on` starts a `chela-ledger-watch` thread to keep the task ledger of the session's
canonical working directory healthy without a model turn. The thread owns its own read-write connection
and read-only probe, scans the ledger's read-only digest when its next check is due, and sweeps
every queue of that cwd whose lease expired (`lease_expires_ms <= now`, raw stored queue names,
at most 64 queues per sweep, re-checked at least 5 s apart and at most 60 s apart, or as soon as
the earliest lease expiry). WakeHub activity (a mail, background or timer offer, or an
arm/disarm/pause gate change) also forces an early re-check, never sooner than the same 5 s
floor or an active backoff; a probe error is logged once per failing transition and backs off
300 s, and a sweep whose queues all fail with a non-lock error logs its failed count and the first
error's fixed `kind: detail` text once per failing transition and backs off 300 s too (a clean sweep logs the recovery). A transient
database lock (`SQLITE_BUSY`/`LOCKED`) on the writer is contention, not a fault: it is retried
after a short 1 s delay instead of the 300 s backoff. A panic in the thread is logged once per
failing transition and also backs off 300 s and waits (never a hot loop; the recovery is logged
when a tick succeeds again). While a STOP file is active, a hard STOP is still held after file
removal, or the hub is disarmed (`/proactive off`) or paused, the thread neither probes, sweeps
nor offers a `Ledger` wake; it rechecks every 250 ms and resumes when the gate opens (a sweep
that moved rows just before the
gate closed still offers its `Ledger` wake once the gate re-opens). Each selected queue
runs in its own `BEGIN IMMEDIATE` transaction through the existing `reclaim_expired`: an
expired lease with attempts left returns to `queued`, one at `max_attempts` becomes `failed`
with reason `lease_exhausted`, and a failing queue never discards results already committed or
stops the other queues (the error is logged as a count and first error, never a raw queue
name; one unreadable queue row is skipped and counted as failed). The sweep writes with actor
`watch:<session id>`. When a sweep moved at least one row, the thread offers the existing wake
source `Ledger`, which coalesces like mail and is rendered as `ledger: expired leases were
reclaimed`; the new wave still goes through the usual STOP, goal and arming gates. The thread
is stopped and joined when the session ends (a subscriber closer wakes it immediately). Hermetic
runs force `off` and say so on stderr. A non-`--proactive` session never starts the thread.
