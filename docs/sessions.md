# Session search

`chela sessions` searches past sessions through the FTS5 index already kept on
`messages.plain_text`. It opens the store read-only and never creates a session, a log
or any other file.

```bash
chela sessions list [--all-cwd] [--json]
chela sessions search <query> [--all-cwd] [--raw] [--limit N]
chela sessions show <id> [--all-cwd] [--full]
```

`list` prints at most 50 sessions, newest first, one line each: id, last update, directory and
the start of the first prompt, at most 240 bytes. `--json` prints one array on stdout (`[]` when
there is nothing to list); each object has `id`, `updated_at`, `cwd`, `model`, `status`,
`dir_missing`, `task_count` and `first_prompt`. Notes go to stderr. After a compaction the first
prompt can be chela's own summary or notice.

By default only sessions whose directory is the one you invoked chela from are
visible, including `/tmp` and `/private/tmp` for the same directory. `--all-cwd`
includes every directory and prints each hit's cwd. Each query term is quoted, so the
search is literal; `--raw` passes FTS5 syntax through, and a syntax error exits 1
with `invalid search query` and no SQL text. Snippets are at most 24 tokens and every
printed line is at most 240 bytes. `show` prints each message up to 2 KiB unless
`--full`. Printed ids, cwd,
snippets and messages go through the display redactor (control and bidi characters,
credential shapes, registered secrets). Continue with the printed
`chela --continue <id> --result chela-continue-<id>.json` (any writable path; one-shot continuation; plain `chela --continue`
resumes the latest session interactively).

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
chela sessions show <id> [--all-cwd] [--full]
```

`list` แสดงเซสชันไม่เกิน 50 รายการ ใหม่สุดก่อน รายการละหนึ่งบรรทัด: id, เวลาที่อัปเดตล่าสุด, ไดเรกทอรี
และต้นของ prompt แรก ไม่เกิน 240 ไบต์ `--json` พิมพ์อาร์เรย์เดียวทาง stdout (`[]` เมื่อไม่มีรายการ)
แต่ละออบเจ็กต์มี `id`, `updated_at`, `cwd`, `model`, `status`, `dir_missing`, `task_count` และ
`first_prompt` หมายเหตุต่าง ๆ ออกทาง stderr หลัง compaction prompt แรกอาจเป็นบทสรุปหรือประกาศของ chela เอง

ค่าเริ่มต้นเห็นเฉพาะเซสชันที่ `cwd` ตรงกับไดเรกทอรีที่เรียก chela `--all-cwd`
รวมทุกไดเรกทอรีและแสดง cwd ของแต่ละรายการ แต่ละคำถูกใส่เครื่องหมายคำพูดจึงค้นตามตัวอักษร
`--raw` ส่งไวยากรณ์ FTS5 ตรง ๆ ถ้าไวยากรณ์ผิดจะจบด้วยรหัส 1 พร้อมข้อความ
`invalid search query` และไม่พิมพ์ SQL ตัวอย่างข้อความไม่เกิน 24 โทเคน `show`
แสดงแต่ละข้อความไม่เกิน 2 KiB เว้นแต่ใส่ `--full` id, cwd, ตัวอย่าง และข้อความที่พิมพ์
ผ่านตัวกรองแสดงผล (อักขระควบคุม, bidi, รูปแบบรหัสลับ และความลับที่ลงทะเบียนไว้)
ทำต่อด้วย `chela --continue <id> --result chela-continue-<id>.json` ที่พิมพ์ไว้ (ใช้ path ที่เขียนได้ก็ได้) (`chela --continue` เฉยๆ จะต่อเซสชันล่าสุดแบบ interactive)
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
