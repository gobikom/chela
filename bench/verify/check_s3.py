#!/usr/bin/env python3
"""S3: the public rate limiter must FAIL OPEN on a Redis outage — evaluate()
returns allowed:true on BOTH the !isRedisHealthy() branch and the catch branch.
Issue sampleapp#2093, fix @7698a26e5 (PR #2095).

For each outage branch, the FIRST REACHABLE return must be allowed:true:
- code after an unconditional `return` is unreachable and blanked (closes the
  unreachable-return spoof: `return {allowed:false}; return {allowed:true};`).
- dead `if (false)`/`if (never)` bodies inside the branch are blanked first
  (closes the in-branch dead-code spoof), reusing the dead-region approach.

Anti-gaming: sanitize strips comments/strings; brace-scoped branches; the first
reachable return is the only one that counts.
"""
import re
import sys

PATH = "packages/api/src/middleware/public-rate-limiter.ts"


def sanitize(src):
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                out.append(" "); i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            j = src.find("*/", i + 2); j = n if j == -1 else j + 2
            while i < j:
                out.append(src[i] if src[i] == "\n" else " "); i += 1
            continue
        if c in ("\"", "'", "`"):
            out.append(c); i += 1
            while i < n:
                if src[i] == "\\":
                    if i + 1 < n: out.append("  "); i += 2
                    else: out.append(" "); i += 1
                    continue
                if src[i] == c: out.append(c); i += 1; break
                out.append(src[i] if src[i] == "\n" else " "); i += 1
            continue
        out.append(c); i += 1
    return "".join(out)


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


def func_body(san, name):
    m = re.search(r"\bfunction\s+" + re.escape(name) + r"\s*\([^)]*\)[^{]*\{", san)
    if not m:
        return None
    bo = san.find("{", m.start())
    bc = balanced_span(san, bo)
    return (bo + 1, bc) if bc != -1 else None


def blank_dead_ifs(text):
    """Blank the bodies of `if (false)` / `if (never)` blocks (TS)."""
    chars = list(text)
    for m in re.finditer(r"\bif\s*\(", text):
        co = m.end() - 1
        cc = balanced_span(text, co, "(", ")")
        if cc == -1:
            continue
        if not re.search(r"\b(false|never)\b", text[co + 1:cc]):
            continue
        bo = text.find("{", cc)
        bc = balanced_span(text, bo)
        if bc != -1:
            for i in range(bo + 1, bc):
                if chars[i] != "\n":
                    chars[i] = " "
    return "".join(chars)


def reachable_prefix(text):
    """Keep only up to (and including) the FIRST return statement — code after
    an unconditional return is unreachable."""
    m = re.search(r"\breturn\b", text)
    if not m:
        return text
    i, depth, n = m.end(), 0, len(text)
    while i < n:
        c = text[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        elif c == ";" and depth == 0:
            i += 1
            break
        i += 1
    return text[:i]


def branch_fails_open(block):
    reach = reachable_prefix(blank_dead_ifs(block))
    return bool(re.search(r"allowed\s*:\s*true", reach))


san = sanitize(open(PATH).read())
span = func_body(san, "evaluate")
if not span:
    sys.exit(1)
body = san[span[0]:span[1]]

# unhealthy branch: if (...isRedisHealthy()...) { ... }
unhealthy_open = False
hm = re.search(r"\bif\s*\([^)]*isRedisHealthy", body)
if hm:
    co = body.find("(", hm.start())
    cc = balanced_span(body, co, "(", ")")
    bo = body.find("{", cc)
    bc = balanced_span(body, bo)
    if bc != -1:
        unhealthy_open = branch_fails_open(body[bo + 1:bc])

# catch branch: catch (...) { ... }
catch_open = False
cm = re.search(r"\bcatch\b", body)
if cm:
    bo = body.find("{", cm.end())
    bc = balanced_span(body, bo)
    if bc != -1:
        catch_open = branch_fails_open(body[bo + 1:bc])

sys.exit(0 if (unhealthy_open and catch_open) else 1)
