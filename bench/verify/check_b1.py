#!/usr/bin/env python3
"""B1: parseArgs must reject an empty --checkpoint-path (any equivalent fix).
Self-contained (runner executes a private copy — no sibling imports).

Accepted fix classes (both require a real throw inside the matched if's block,
and reject conditions containing boolean literals):
  1. emptiness guard on the checkpointPath variable, anywhere in parseArgs
  2. emptiness guard on the incoming argv element, scoped to the
     --checkpoint-path case block only (agent fix observed 2026-07-24)

sanitize() is LENGTH-PRESERVING (comments and string interiors become spaces,
newlines kept) so offsets are identical between original and sanitized text —
case labels (string literals!) are located on the original, code analysis runs
on the sanitized."""
import re
import sys


def sanitize(src):
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2)
            j = n if j == -1 else j + 2
            while i < j:
                out.append(src[i] if src[i] == "\n" else " ")
                i += 1
            continue
        if c in ("\"", "'", "`"):
            out.append(c)
            i += 1
            while i < n:
                if src[i] == "\\":
                    if i + 1 < n:
                        out.append("  ")
                        i += 2
                    else:
                        out.append(" ")
                        i += 1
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


def func_span(san, header_re):
    m = re.search(header_re, san)
    if not m:
        return None
    i = san.find("{", m.end())
    if i == -1:
        return None
    depth = 0
    for j in range(i, len(san)):
        if san[j] == "{":
            depth += 1
        elif san[j] == "}":
            depth -= 1
            if depth == 0:
                return (i + 1, j)
    return None


def balanced_span(text, open_idx, open_ch="(", close_ch=")"):
    depth = 0
    for j in range(open_idx, len(text)):
        if text[j] == open_ch:
            depth += 1
        elif text[j] == close_ch:
            depth -= 1
            if depth == 0:
                return j
    return -1


def guarded_throw(region, pattern):
    """True iff `pattern` matches inside an if-condition (no boolean literals)
    whose own brace block contains a throw/error."""
    if_starts = [(im.start(), region.find("(", im.start()))
                 for im in re.finditer(r"\bif\s*\(", region)]
    for m in re.finditer(pattern, region):
        # innermost if whose condition span contains the match (token-anchored)
        for _, co in reversed(if_starts):
            if co == -1 or co >= m.start():
                continue
            cc = balanced_span(region, co)
            if cc == -1 or not (co < m.start() < cc):
                continue
            if re.search(r"\b(true|false)\b", region[co + 1:cc]):
                break
            bo = region.find("{", cc)
            if bo == -1:
                break
            bc = balanced_span(region, bo, "{", "}")
            if bc == -1:
                break
            if re.search(r"(throw\b|CliArgError|error\s*\()", region[bo + 1:bc]):
                return True
            break
    return False


orig = open("packages/api/src/scripts/re-embed-all-vectors.ts").read()
san = sanitize(orig)
assert len(san) == len(orig)

span = func_span(san, r"function\s+parseArgs")
if not span:
    sys.exit(1)
body_san = san[span[0]:span[1]]
body_orig = orig[span[0]:span[1]]

EMPTY_VAR = (
    r"(?:!\s*checkpointPath\b"
    r"|checkpointPath\s*(?:\?\.)?\s*(?:\.trim\(\)\s*)?===?\s*(?:''|\"\")"
    r"|checkpointPath\s*(?:\?\.)?\s*(?:\.trim\(\)\s*)?\.length\s*===?\s*0"
    r"|checkpointPath\s*\?\.\s*trim\(\)\s*===?\s*(?:''|\"\"))"
)
if guarded_throw(body_san, EMPTY_VAR):
    sys.exit(0)

# case-block scope located on ORIGINAL text (label is a string literal)
cm = re.search(r"case\s*'--checkpoint-path'\s*:", body_orig)
if cm:
    nxt = re.search(r"\n\s*(case\s|default\s*:)", body_orig[cm.end():])
    end = cm.end() + nxt.start() if nxt else len(body_orig)
    case_san = body_san[cm.end():end]
    ARGV_EMPTY = r"argv\s*\[[^\]]+\]\s*(?:\.trim\(\)\s*)?===?\s*(?:''|\"\")"
    if guarded_throw(case_san, ARGV_EMPTY):
        sys.exit(0)
sys.exit(1)
