#!/usr/bin/env python3
"""B2: prisma.$disconnect() in the finally block must run on all main() exit paths.
Self-contained (runner executes a private copy — no sibling imports).

Anti-gaming properties (review round 2):
- comments stripped, brace-balanced main() body extraction
- single conservative property: NO process.exit( call may remain before the finally
  block. The prior "disconnect-immediately-before-exit" alternative acceptance was
  REMOVED — it was defeatable with dead branches (`if (false) { await ...disconnect() }`)
  and duplicating disconnects is not the behavior the issue asks for. process.exitCode
  (the reachable-finally pattern) is the accepted fix class. Conservative direction:
  gaming attempts that HIDE exits in dead code still fail (the call text remains)."""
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


src = sanitize(open("packages/api/src/scripts/re-embed-all-vectors.ts").read())
body = func_body(src, r"async\s+function\s+main")
if not body:
    sys.exit(1)
fin = body.find("finally")
if fin == -1:
    sys.exit(1)  # finally with $disconnect must still exist
if not re.search(r"\$disconnect\s*\(", body[fin:]):
    sys.exit(1)
pre = body[:fin]
if re.search(r"process\.exit\s*\(", pre):
    sys.exit(1)
sys.exit(0)
