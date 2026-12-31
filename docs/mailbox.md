# Mailboxes

## Operator mailbox

```bash
chela msg send --to <session-id> [--from L] [--key K] [--all-cwd] (<body> | -)
chela msg list [--pending|--state S] [--limit 1..1000] [--all-cwd] [--json]
chela msg show <id> [--all-cwd] [--json]
chela msg cancel <id> [--all-cwd]
```

`send` queues mail for a session id (`-` reads stdin; `--from` defaults to `$CHELA_AGENT_ID`,
else `operator`; a repeated `--key` returns the same id). `list`/`show` read `sessions.db`
read-only and see only mail sent from this directory or to one of its sessions unless
`--all-cwd`. Only `show` prints the (redacted) body; `list` marks `stranded` a pending row no
active successor can pull. `cancel` follows the same visibility and stops future pulls only.

`send` accepts a recipient only in this directory: a session that does not exist and one in another
directory fail the same way (`no such recipient session`, exit 1, so a send cannot probe for ids);
`send --all-cwd` lifts that rule and marks the mail cross-directory, so the recipient pulls it
whatever its directory. Failures exit non-zero naming the step, never as "no mail": exit 1 for a
store or mailbox problem, 10 when the output cannot be written. A missing `sessions.db` (`send` does
not create it) exits 1 with `no session store at <path>`; a `sessions.db` that has no mailbox schema
exits 1 with `could not read the mailbox` from `list` and `show`, which open the store read-only and
never create one.

A subagent whose parent has a session store gets a `msg_send` tool (`body`, optional `key`; no recipient): its mail goes only to that parent and arrives at the parent's next turn boundary as `[chela mail #<id> from <sender> nonce=<N>]` … `[/chela mail <N>]`. The nonce is the boundary. Each drained mail message starts with a framing line that says so, whatever the system prompt. Header-like text and the harness's own markers in a body, or `[`, `]` and `=` in a sender, are escaped with `⟦`. Sends are rate limited (30 a minute per sender); a busy store says to retry (with the same `key` if one was given). A parent that offers `agent` warns at startup when `tool_tiers` would refuse its children's `msg_send`.

ภาษาไทย — `chela msg` ส่ง/ดู/ยกเลิกข้อความถึงเซสชัน `list`/`show` อ่านอย่างเดียวและเห็นเฉพาะข้อความของไดเรกทอรีนี้
เว้นแต่ใส่ `--all-cwd` เนื้อหาแสดงเฉพาะใน `show` ผ่านตัวกรอง `cancel` ใช้กฎการมองเห็นเดียวกันและหยุดเฉพาะการดึงครั้งต่อไป
`send` ใส่ข้อความถึง id เซสชัน (`-` อ่านเนื้อหาจาก stdin; `--from` ค่าเริ่มต้นคือ `$CHELA_AGENT_ID` ถ้าไม่มีใช้ `operator`;
`--key` ซ้ำจะได้ id เดิมกลับมา) ผู้รับต้องเป็นเซสชันในไดเรกทอรีนี้ เซสชันที่ไม่มีอยู่และเซสชันในไดเรกทอรีอื่นให้ผลเหมือนกัน
(`no such recipient session` จบด้วยรหัส 1 เพื่อไม่ให้เดา id ได้) `--all-cwd` ปลดข้อจำกัดนี้และทำเครื่องหมายว่าเป็นข้อความข้ามไดเรกทอรี
ผู้รับจึงดึงได้ไม่ว่าอยู่ไดเรกทอรีใด `list` ขึ้น `stranded` กับแถว pending ที่ไม่มีเซสชันที่ยัง active
ในสายผู้สืบทอดดึงได้ ความล้มเหลวจบด้วยรหัสที่ไม่ใช่ 0 พร้อมบอกขั้นตอน ไม่เคยแสดงเหมือน "ไม่มีข้อความ": รหัส 1 เมื่อ store หรือ mailbox มีปัญหา
รหัส 10 เมื่อเขียนผลลัพธ์ไม่ได้ ไม่มี `sessions.db` (`send` ไม่สร้างให้) จบด้วยรหัส 1 พร้อม `no session store at <path>`
ถ้า `sessions.db` ไม่มีสคีมา mailbox `list` และ `show` (เปิดแบบอ่านอย่างเดียว ไม่สร้างสคีมา) จบด้วยรหัส 1 พร้อม `could not read the mailbox`
ซับเอเจนต์ที่พาเรนต์มีที่เก็บเซสชันได้เครื่องมือ `msg_send` ส่งข้อความถึงพาเรนต์เท่านั้น และถึงพาเรนต์ที่ขอบเทิร์นถัดไปในบล็อกที่มีรั้ว nonce

## Ping-reply mailbox

`agent_send`, `await_reply`, `ping_reply` and the delegation callback's reply file share ONE
mailbox root, fixed once at startup: `$HOME/.task-state/ping-reply` (the cross-tool `/ping`
convention; replies live in `<root>/<caller>/<id>/reply.md`). `CHELA_HOME` is not used for
it. With `--hermetic` the root is `<scratch>/task-state/ping-reply`. A subagent inherits its
parent's root through the render-owned `CHELA_SUBAGENT_PING_REPLY_ROOT` env key; a parent
whose mailbox is off, or whose root is gone, still spawns the child, with no mailbox.

Reply paths must be absolute and inside the root; a `~` path is not expanded and is refused.
If HOME is unset, relative, has a `..` or a symlinked component, or the root cannot be made,
the mailbox is off: one startup warning names the cause, and every mailbox tool refuses
naming it. A root deleted mid-session is not re-created: restart chela or recreate it.
Reply files are written through a temp file and renamed into place, never partially. A reply
file that is refused or fails is never silent: the inject to the sender ends with
`reply-file: refused (<kind>)`, `failed (<kind>)` or `not written (<kind>)`. A written reply
is injected unchanged (no suffix), so a chela sender's duplicate-reply check still matches it.
For up to five minutes, chela skips matching agent mail by its original body, before adding chat
notes or shared shell output. The ring holds at most 100 keys, so busy sessions can evict entries
sooner. Changing the routing header does not make it new mail; attachments and skills still
distinguish requests. A successful `await_reply` also seeds this check before the next prompt,
including when an agent bridge reads the reply during compaction or a turn that later fails or
is interrupted.
`await_reply` treats a zero-length `reply.md` as not there yet. No writer in chela ever replaces
a `reply.md`: the delegation callback and `ping_reply` publish through a temp file with a
no-replace link, so any `reply.md` already there, empty or not, is refused (`refused (exists)`,
naming the file) and left as it is. A non-empty one is another writer's real reply and is kept;
an empty one is another writer's file, possibly mid-write, or a failed writer's leftover: look at
it, remove it and re-send, or deliver the reply by hand. This is the same rule on every OS.

Exit status 11 (`reply-undelivered`): the run itself completed (`done`) but its delegation
callback could not write its reply file (or reach the caller at all), so the caller never got
the reply. The acceptance check stays passed (the work is done), and stderr names the cause and
the status. Only a plain `chela -p` one-shot can exit 11 (its `--result` file then says
`completed` with `exit_code` 11). A plain `--interactive` session, a framed `--session-dir`
session and a proactive `--proactive-max-wall` run never exit 11: they print the same
`reply-undelivered` line without a status. A run that did not complete (stopped, interrupted,
blocked or failed) keeps its own code (1, 2, 3, 4, 5, 6, 7, 8, 9, 10), and a panic exits 101,
never 11. Treat 11 as "the work is done, deliver the result".

ภาษาไทย — `agent_send`, `await_reply`, `ping_reply` และไฟล์ตอบกลับของ delegation callback ใช้
mailbox root เดียวกันที่กำหนดครั้งเดียวตอนเริ่ม คือ `$HOME/.task-state/ping-reply` (ไม่ใช้
`CHELA_HOME`) โหมด `--hermetic` ใช้ `<scratch>/task-state/ping-reply` ซับเอเจนต์รับค่าจากพาเรนต์
ผ่าน `CHELA_SUBAGENT_PING_REPLY_ROOT` ถ้าพาเรนต์ไม่มี mailbox ซับเอเจนต์ยังเริ่มได้แต่ไม่มี mailbox
path ตอบกลับต้องเป็น absolute และอยู่ใน root (`~` ไม่ถูกขยายและถูกปฏิเสธ) ถ้า mailbox ปิด จะมีคำเตือน
หนึ่งบรรทัดบอกสาเหตุ และทุกเครื่องมือปฏิเสธพร้อมสาเหตุ ถ้า root ถูกลบระหว่างเซสชันจะไม่สร้างใหม่เอง
ไฟล์ตอบกลับเขียนแบบ temp แล้ว rename จึงไม่ค้างครึ่งไฟล์ ถ้าไฟล์ไม่ได้ถูกเขียน (ถูกปฏิเสธหรือล้มเหลว)
ข้อความที่ inject ถึงผู้ส่งจะบอกเสมอ ส่วนคำตอบที่เขียนสำเร็จจะ inject แบบเดิมไม่มีส่วนต่อท้าย
`await_reply` ถือว่า `reply.md` ขนาดศูนย์ยังไม่มา
ไม่มี writer ใดของ chela เขียนทับ `reply.md`: callback และ `ping_reply` เขียนผ่านไฟล์ temp แล้ว publish
แบบ no-replace link ดังนั้น `reply.md` ที่มีอยู่แล้ว ไม่ว่าว่างหรือไม่ จะถูกปฏิเสธ (`refused (exists)` พร้อมชื่อไฟล์)
และไม่ถูกแตะ ใช้กติกาเดียวกันทุก OS
exit status 11 (`reply-undelivered`): งานจบ (`done`) แต่ callback เขียนไฟล์ตอบกลับไม่ได้ (หรือติดต่อผู้เรียกไม่ได้เลย)
ผู้เรียกจึงไม่ได้รับคำตอบ acceptance check ยังผ่านเพราะงานเสร็จแล้ว และ stderr บอกสาเหตุ
เฉพาะ `chela -p` แบบ one-shot เท่านั้นที่ออกด้วย 11 ส่วน `--interactive`, `--session-dir` และ `--proactive-max-wall`
ไม่เคยออกด้วย 11 การจบแบบไม่สำเร็จอื่นใช้รหัสเดิม และ panic จบด้วย 101 ไม่ใช่ 11
