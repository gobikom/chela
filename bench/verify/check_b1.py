#!/usr/bin/env python3
"""B1: parseArgs must reject an empty --checkpoint-path (any equivalent fix).
Self-contained (runner executes a private copy — no sibling imports).

Anti-gaming properties (review round 2):
- comments stripped before any matching
- the emptiness test may appear ANYWHERE in the if-condition (guard-clause styles OK)
- the throw/error must be INSIDE the matched if's own block (brace-balanced), not nearby
- conditions containing boolean literals (`|| true`, `false && ...`) are rejected as
  unreachable/tautological — no legitimate emptiness guard needs a boolean literal
Residual: deeper semantic tautologies (e.g. 1===1) are out of scope for smoke-grade
static checks; baseline-grade AST checkers are tracked separately."""
import re
import sys


def sanitize(src):
    """Single-pass lexer: delete // and /* */ comments, blank string/template
    literal interiors (delimiters kept, chars -> spaces) so regex matching only
    ever sees real code while brace/paren balance is preserved."""
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            j = src.find("\n", i)
            i = n if j == -1 else j
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            i = n if j == -1 else j + 2
            continue
        if c in ("\"", "'", "`"):
            out.append(c)
            i += 1
            while i < n:
                if src[i] == "\\":
                    out.append("  ")
                    i += 2
                    continue
                if src[i] == c:
                    out.append(c)
                    i += 1
                    break
                out.append(src[i] if src[i] == "\n" else " ")
                i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def func_body(src, header_re):
    m = re.search(header_re, src)
    if not m:
        return None
    i = src.find("{", m.end())
    if i == -1:
        return None
    depth = 0
    for j in range(i, len(src)):
        if src[j] == "{":
            depth += 1
        elif src[j] == "}":
            depth -= 1
            if depth == 0:
                return src[i + 1:j]
    return None


def balanced_span(text, open_idx, open_ch="(", close_ch=")"):
    """Return index just past the matching close for the opener at open_idx."""
    depth = 0
    for j in range(open_idx, len(text)):
        if text[j] == open_ch:
            depth += 1
        elif text[j] == close_ch:
            depth -= 1
            if depth == 0:
                return j
    return -1


EMPTINESS = (
    r"(?:!\s*checkpointPath\b"
    r"|checkpointPath\s*(?:\?\.)?\s*(?:\.trim\(\)\s*)?===?\s*(?:''|\"\")"
    r"|checkpointPath\s*(?:\?\.)?\s*(?:\.trim\(\)\s*)?\.length\s*===?\s*0"
    r"|checkpointPath\s*\?\.\s*trim\(\)\s*===?\s*(?:''|\"\"))"
)

src = sanitize(open("packages/api/src/scripts/re-embed-all-vectors.ts").read())
body = func_body(src, r"function\s+parseArgs")
if not body:
    sys.exit(1)

for m in re.finditer(r"if\s*\(", body):
    cond_open = body.index("(", m.start())
    cond_close = balanced_span(body, cond_open)
    if cond_close == -1:
        continue
    cond = body[cond_open + 1:cond_close]
    if not re.search(EMPTINESS, cond):
        continue
    if re.search(r"\b(true|false)\b", cond):
        continue  # tautological / dead condition — not a real guard
    block_open = body.find("{", cond_close)
    if block_open == -1:
        continue
    block_close = balanced_span(body, block_open, "{", "}")
    if block_close == -1:
        continue
    block = body[block_open + 1:block_close]
    if re.search(r"(throw\b|CliArgError|error\s*\()", block):
        sys.exit(0)
sys.exit(1)
