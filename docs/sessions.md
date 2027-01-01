# Session search

`chela sessions` searches past sessions through the FTS5 index already kept on
`messages.plain_text`. It opens the store read-only and never creates a session, a log
or any other file.

```bash
chela sessions list [--all-cwd] [--json]
chela sessions search <query> [--all-cwd] [--raw] [--limit N]
chela sessions show <id> [--all-cwd] [--full | --json]
```

`list` prints at most 50 sessions, newest first, one line each: id, last update, directory and
the start of the first prompt, at most 240 bytes. `--json` prints one array on stdout (`[]` when
there is nothing to list); each object has `id`, `updated_at`, `cwd`, `model`, `status`,
`dir_missing`, `task_count` and `first_prompt`. Notes go to stderr. After a compaction the first
prompt can be chela's own summary or notice.

`show <id> --json` prints one object on one line, for a program that displays the chat. It has
the keys `list --json` gives for the session (at any age) and three more:

```json
{"compacted":false,"cwd":"/work","dir_missing":false,"first_prompt":"fix the test","id":"<id>",
 "messages":[
  {"role":"user","saved_at":"2026-12-28T10:00:00Z","text":"fix the test","truncated":false},
  {"role":"assistant","saved_at":"2026-12-28T10:00:05Z","text":"Looking.","tools":["bash"],"truncated":false}],
 "model":"<model>","omitted_messages":0,"status":"completed","task_count":0,
 "updated_at":"2026-12-28T10:00:05Z"}
```

- `messages` is oldest first. The store keeps each message's position in the session, so a
  compaction summary stands in front of the messages it kept; a session last saved
  before positions were stored still shows the summary after them. `role` is `user` or `assistant`; `text` is redacted as the text
  form redacts it and can hold line breaks. `saved_at` is when the message was first saved to
  the store, not when it was typed. `tools` (absent when empty) holds bare tool names.
- Not given: system prompts, reasoning, chela's injected notes, tool inputs and tool results.
  Text you sent to steer a running turn is given as `user`.
- A `user` text is what you typed. The plan notes, the note of files you edited and the shared
  shell output that chela puts in front of a prompt are cut off; a skill turn shows its
  arguments only; `[continuation]`, the `/retry` prompt and a skill turn without arguments are
  left out. The placeholder for attachments that are not kept is cut off too, so a prompt that
  was only attachments is left out. These are known by their exact stored form, so text you type
  or paste in that very form and place is treated the same way. When a compaction has cut a
  stored prompt short inside one of those blocks, the message is left out.
- `first_prompt` is the same as in `list --json`: it can hold what is cut off above, and after a
  compaction the summary or the notice. The closing summary of the `done`
  tool is a tool input, so it is not in `text`: such a message has `"tools":["done"]` and can
  have an empty `text`.
- Limits: 64 KiB of text in one message (`truncated` is `true` and the end is cut), 1 MiB of
  text in all and 1000 messages. The two totals drop the oldest messages, counted in
  `omitted_messages`. Sizes are of the text before JSON escaping.
- `compacted` is `true` when compaction has replaced older messages: they are gone from the
  store, and the summary or notice that stands for them is not given. The store does not mark
  them, so a message you typed that begins with that exact text is taken for one.
- Errors are those of the text form: a message on stderr, nothing on stdout, the same exit
  code. A stored message that cannot be parsed is an error too. `--full` cannot be combined
  with `--json`. Reading takes no lease, so it works while the session is open elsewhere.

By default only sessions whose directory is the one you invoked chela from are
visible, including `/tmp` and `/private/tmp` for the same directory. `--all-cwd`
includes every directory and prints each hit's cwd. Each query term is quoted, so the
search is literal; `--raw` passes FTS5 syntax through, and a syntax error exits 1
with `invalid search query` and no SQL text. Snippets are at most 24 tokens and every
printed line is at most 240 bytes. `show` prints each message up to 2 KiB unless
`--full`. Printed ids, cwd,
snippets and messages go through the display redactor (control and bidi characters,
credential shapes, registered secrets). Continue with the printed
`chela --continue <id> --result chela-continue-<id>.json` (any writable path; this starts a new one-shot run that gets the task state (plan) and the goal of the earlier session, and its summary if one was stored when the context ran out, not its messages; plain `chela --continue <id>` restores the messages and resumes it interactively, and plain `chela --continue` resumes the latest session).

The directory you invoke chela from is read once, at the start. If it cannot be read or
resolved (deleted, not a directory, a parent without permission), `list`, `search` and `show` exit 1
with `cannot read the current directory: <kind>` or `cannot resolve the current directory:
<kind>` before any hit is examined; `--all-cwd` does not use it. A hit whose stored directory
cannot be read is skipped: stderr gets one line with the count and the error kinds (never a
path), and stdout's last line reads `N hits (M skipped)`. When every hit was skipped, `search`
exits 1. When `--limit` stops the search while rows remain unexamined, both say `at least M`.
A store that cannot be read exits 1 with `could not read the session store`, not `invalid
search query`.

A session whose stored directory no longer exists is never in this directory, so the default
view does not list it. `search` instead prints one stderr line, `N session(s) with a missing
directory are hidden from this view; use --all-cwd to see them` (`at least N` when `--limit` stops
the search with rows unexamined), and `show <id>` of such a
session exits 1 with `session directory missing (use --all-cwd)`. With `--all-cwd`, `search`
lists it with `(dir missing)` after its id and the last line reads `N hits (M dir missing)`;
`show` prints `--- (dir missing) ---` before its messages.

ภาษาไทย — `chela sessions` ค้นเซสชันเก่าผ่านดัชนี FTS5 ที่มีอยู่แล้วบน
`messages.plain_text` โดยเปิดฐานข้อมูลแบบอ่านอย่างเดียว และไม่สร้างเซสชัน ไฟล์ล็อก
หรือไฟล์อื่นใด

```bash
chela sessions list [--all-cwd] [--json]
chela sessions search <คำค้น> [--all-cwd] [--raw] [--limit N]
chela sessions show <id> [--all-cwd] [--full | --json]
```

`list` แสดงเซสชันไม่เกิน 50 รายการ ใหม่สุดก่อน รายการละหนึ่งบรรทัด: id, เวลาที่อัปเดตล่าสุด, ไดเรกทอรี
และต้นของ prompt แรก ไม่เกิน 240 ไบต์ `--json` พิมพ์อาร์เรย์เดียวทาง stdout (`[]` เมื่อไม่มีรายการ)
แต่ละออบเจ็กต์มี `id`, `updated_at`, `cwd`, `model`, `status`, `dir_missing`, `task_count` และ
`first_prompt` หมายเหตุต่าง ๆ ออกทาง stderr หลัง compaction prompt แรกอาจเป็นบทสรุปหรือประกาศของ chela เอง

`show <id> --json` พิมพ์ออบเจ็กต์เดียวในบรรทัดเดียว สำหรับโปรแกรมที่จะแสดงแชต มีคีย์เดียวกับที่
`list --json` ให้ของเซสชันนั้น (เก่าแค่ไหนก็ได้) และเพิ่มสามคีย์ `messages`, `omitted_messages`, `compacted`
(ตัวอย่างอยู่ในส่วนภาษาอังกฤษ)

- `messages` เรียงเก่าสุดก่อน ฐานข้อมูลเก็บตำแหน่งของแต่ละข้อความในเซสชัน บทสรุปของ compaction จึงอยู่หน้าข้อความที่เก็บไว้ ส่วนเซสชันที่บันทึกครั้งสุดท้ายก่อนมีการเก็บตำแหน่งจะยังแสดงบทสรุปไว้หลังข้อความเหล่านั้น `role` เป็น `user` หรือ `assistant` ส่วน `text` ปิดบังความลับแบบเดียวกับรูปแบบข้อความ
  และมีการขึ้นบรรทัดใหม่ได้ `saved_at` คือเวลาที่บันทึกลงฐานข้อมูลครั้งแรก ไม่ใช่เวลาที่พิมพ์ `tools`
  (ไม่มีคีย์นี้เมื่อว่าง) มีเฉพาะชื่อเครื่องมือ
- ไม่ให้: system prompt, reasoning, หมายเหตุที่ chela แทรกเอง, อินพุตและผลลัพธ์ของเครื่องมือ
  ข้อความที่คุณส่งเพื่อกำกับ turn ที่กำลังทำงานให้เป็น `user` สรุปปิดท้ายของเครื่องมือ `done` เป็นอินพุตของเครื่องมือ
  จึงไม่อยู่ใน `text` ข้อความแบบนั้นมี `"tools":["done"]` และ `text` อาจว่าง
- `text` ของ `user` คือสิ่งที่คุณพิมพ์ หมายเหตุของ plan, หมายเหตุว่าคุณแก้ไฟล์ใด และผลลัพธ์ shell ที่แชร์
  ซึ่ง chela ใส่ไว้หน้า prompt จะถูกตัดออก turn ของ skill แสดงเฉพาะอาร์กิวเมนต์ ส่วน `[continuation]`,
  prompt ของ `/retry` และ turn ของ skill ที่ไม่มีอาร์กิวเมนต์จะไม่แสดง ทั้งหมดนี้จำจากรูปแบบที่บันทึกไว้แบบตรงตัว
  ข้อความแทนไฟล์แนบที่ไม่ได้เก็บไว้ก็ถูกตัดออกด้วย prompt ที่มีแต่ไฟล์แนบจึงไม่แสดง
  ข้อความที่คุณพิมพ์หรือวางในรูปแบบและตำแหน่งนั้นพอดีจะถูกจัดการแบบเดียวกัน ถ้า compaction ตัด prompt
  ที่บันทึกไว้ให้สั้นลงกลางบล็อกเหล่านั้น ข้อความนั้นจะไม่แสดง
- `first_prompt` เหมือนใน `list --json` จึงอาจมีส่วนที่ถูกตัดข้างต้น และหลัง compaction อาจเป็นบทสรุปหรือประกาศ
- ขีดจำกัด: ข้อความละ 64 KiB (`truncated` เป็น `true` และตัดส่วนท้าย) รวม 1 MiB และไม่เกิน 1000 ข้อความ
  ขีดจำกัดรวมตัดข้อความเก่าสุดทิ้งและนับไว้ใน `omitted_messages` ขนาดวัดก่อน escape เป็น JSON
- `compacted` เป็น `true` เมื่อ compaction แทนที่ข้อความเก่าไปแล้ว ข้อความเหล่านั้นไม่อยู่ในฐานข้อมูล
  และไม่ให้บทสรุปหรือประกาศที่ใช้แทน ฐานข้อมูลไม่ได้ทำเครื่องหมายสองอย่างนี้ไว้ ข้อความที่คุณพิมพ์ซึ่ง
  ขึ้นต้นด้วยข้อความนั้นพอดีจึงถูกถือว่าเป็นอย่างเดียวกัน
- ข้อผิดพลาดเหมือนรูปแบบข้อความ: ข้อความทาง stderr, stdout ว่าง, รหัสออกเดียวกัน ข้อความที่บันทึกไว้แต่ parse
  ไม่ได้ก็เป็นข้อผิดพลาด ใช้ `--full` ร่วมกับ `--json` ไม่ได้ การอ่านไม่จับ lease จึงใช้ได้ขณะเซสชันเปิดอยู่ที่อื่น

ค่าเริ่มต้นเห็นเฉพาะเซสชันที่ `cwd` ตรงกับไดเรกทอรีที่เรียก chela `--all-cwd`
รวมทุกไดเรกทอรีและแสดง cwd ของแต่ละรายการ แต่ละคำถูกใส่เครื่องหมายคำพูดจึงค้นตามตัวอักษร
`--raw` ส่งไวยากรณ์ FTS5 ตรง ๆ ถ้าไวยากรณ์ผิดจะจบด้วยรหัส 1 พร้อมข้อความ
`invalid search query` และไม่พิมพ์ SQL ตัวอย่างข้อความไม่เกิน 24 โทเคน `show`
แสดงแต่ละข้อความไม่เกิน 2 KiB เว้นแต่ใส่ `--full` id, cwd, ตัวอย่าง และข้อความที่พิมพ์
ผ่านตัวกรองแสดงผล (อักขระควบคุม, bidi, รูปแบบรหัสลับ และความลับที่ลงทะเบียนไว้)
ทำต่อด้วย `chela --continue <id> --result chela-continue-<id>.json` ที่พิมพ์ไว้ (ใช้ path ที่เขียนได้ก็ได้) (ตัวนี้เริ่ม run ใหม่แบบ one-shot ที่ได้ task state (plan) และ goal ของเซสชันก่อน พร้อมบทสรุปถ้ามีการบันทึกไว้ตอน context เต็ม แต่ไม่ได้ข้อความสนทนา; `chela --continue <id>` เฉยๆ จะคืนข้อความและต่อเซสชันนั้นแบบ interactive และ `chela --continue` เฉยๆ จะต่อเซสชันล่าสุด)
ไดเรกทอรีที่เรียก chela ถูกอ่านครั้งเดียวตอนเริ่ม ถ้าอ่านหรือ resolve ไม่ได้ (ถูกลบ, ไม่ใช่ไดเรกทอรี,
ไม่มีสิทธิ์ในไดเรกทอรีแม่) `list`, `search` และ `show` จบด้วยรหัส 1 พร้อม `cannot read the current directory: <kind>`
หรือ `cannot resolve the current directory: <kind>` ก่อนตรวจผลใด ๆ (`--all-cwd` ไม่ใช้ค่านี้) ผลที่อ่าน
ไดเรกทอรีที่บันทึกไว้ไม่ได้จะถูกข้ามและนับ: stderr หนึ่งบรรทัดบอกจำนวนและชนิดข้อผิดพลาด (ไม่พิมพ์ path)
และบรรทัดสุดท้ายของ stdout เป็น `N hits (M skipped)` ถ้าทุกผลถูกข้าม `search` จบด้วยรหัส 1
ถ้า `--limit` หยุดการค้นขณะยังมีแถวที่ไม่ได้ตรวจ
จะบอก `at least M` ฐานข้อมูลที่อ่านไม่ได้จบด้วยรหัส 1 พร้อม `could not read the session store`
ไม่ใช่ `invalid search query`

เซสชันที่ไดเรกทอรีที่บันทึกไว้ไม่มีอยู่แล้วไม่มีทางเป็นไดเรกทอรีนี้ มุมมองค่าเริ่มต้นจึงไม่แสดง `search`
พิมพ์ stderr หนึ่งบรรทัดแทน `N session(s) with a missing directory are hidden from this view; use
--all-cwd to see them` (เป็น `at least N` เมื่อ `--limit` หยุดการค้นขณะยังมีแถวที่ไม่ได้ตรวจ) และ `show <id>` ของเซสชันแบบนี้จบด้วยรหัส 1 พร้อม `session directory missing
(use --all-cwd)` เมื่อใส่ `--all-cwd` `search` แสดงเซสชันนั้นโดยมี `(dir missing)` ต่อท้าย id และบรรทัด
สุดท้ายเป็น `N hits (M dir missing)` ส่วน `show` พิมพ์ `--- (dir missing) ---` ก่อนข้อความ
