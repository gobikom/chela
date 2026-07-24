#!/usr/bin/env python3
"""R1: every camelCase timestamp field (createdAt / updatedAt) in schema.prisma
must carry a field-level @map to its snake_case column, so raw SQL (snake_case)
and Prisma (camelCase) agree. Issue sampleapp#2108, fix sampleapp#2113 (merge
002592b8). Pre-fix: 9 timestamp fields across 8 models lacked @map, causing
'column o.created_at does not exist' crashes in raw SQL.

Structural check only — NO `prisma validate` (the verify sandbox is network-off
and the Prisma CLI is unavailable). schema.prisma is parsed by brace-balancing
model blocks and inspecting each timestamp field declaration (wherever it sits
in the block — multi-line or one-line models).

Property: ZERO timestamp fields lack their correct snake_case @map. (The merged
fix is complete — post-fix every createdAt/updatedAt is mapped — so this
systemic property is GREEN on the fix and RED on the pre-fix 9-missing state.)

DESTRUCTIVE-RENAME defense (R2 review): the requested refactor ADDS @map; it
must NOT rename the camelCase field to snake_case (which would break every
Prisma API caller using `.createdAt`). So the schema must ALSO contain no
snake_case timestamp field names (`created_at`/`updated_at` as field decls) —
their presence means the field was renamed instead of mapped.

Anti-gaming (EVAL-STANDARDS §2, accumulated classes):
- @map in a COMMENT: Prisma line comments (//, ///) are stripped before parse.
- @@map vs @map (boundary/segment): only a FIELD-level @map counts — matched
  with a negative lookbehind so a model-level @@map( does not satisfy it.
- @map("wrongCase"): the @map value must EQUAL the snake_case of the field
  (createdAt -> "created_at"); @map("createdAt") fails.
- a timestamp field with NO @map at all -> violation.
- destructive rename (createdAt -> created_at): rejected — see above.
"""
import re
import sys

PATH = "packages/api/prisma/schema.prisma"


def snake(name):
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()


def balanced_span(text, open_idx, open_ch="{", close_ch="}"):
    depth = 0
    for j in range(open_idx, len(text)):
        if text[j] == open_ch:
            depth += 1
        elif text[j] == close_ch:
            depth -= 1
            if depth == 0:
                return j
    return -1


def model_blocks(src):
    out = []
    for m in re.finditer(r"\bmodel\s+\w+\s*\{", src):
        bo = m.end() - 1
        bc = balanced_span(src, bo)
        if bc != -1:
            out.append(src[bo + 1:bc])
    return out


def strip_comments(src):
    return "\n".join((l if "//" not in l else l[:l.find("//")]) for l in src.splitlines())


src = strip_comments(open(PATH).read())
TS = re.compile(r"\b(createdAt|updatedAt)\s+DateTime\b")
# snake_case timestamp field names = a destructive rename (createdAt -> created_at)
SNAKE_TS = re.compile(r"\b(created_at|updated_at)\s+DateTime\b")


def map_for(field):
    return re.compile(r"(?<!@)@map\(\s*[\"']" + re.escape(snake(field)) + r"[\"']\s*\)")


# destructive-rename defense: no model may declare a snake_case timestamp field
for block in model_blocks(src):
    if SNAKE_TS.search(block):
        sys.exit(1)

violations = []
for block in model_blocks(src):
    for m in TS.finditer(block):
        field = m.group(1)
        eol = block.find("\n", m.start())
        decl = block[m.start():eol if eol != -1 else len(block)]
        if not map_for(field).search(decl):
            violations.append(field)

if violations:
    sys.exit(1)
sys.exit(0)
