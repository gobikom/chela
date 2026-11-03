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

Helper shape (chela#766): `return failOpenDecision(spec)` counts when the
same-file helper's own first reachable return is allowed:true (followed up to
3 hops, same rules). A helper that returns allowed:false, is not defined in
the file, or is defined more than once (shadowed), does not. `allowed: true`
counts only in the value the first reachable return yields (the returned
expression, or the object literal a returned name was assigned), and an
expression-bodied arrow helper ends at its expression end, not at the next `;`.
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


def arrow_expr_end(text, i):
    """End of an expression-bodied arrow starting at text[i]: the first `;`,
    `,` or closing bracket at depth 0, or a newline at depth 0 (ASI)."""
    depth, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return i
            depth -= 1
        elif depth == 0 and (c in ";," or c == "\n"):
            return i
        i += 1
    return n


def helper_body(name):
    """Body of a same-file helper `function name(...) {...}` or
    `const name = (...) => {...}` / `=> ({...})`. An expression-bodied arrow is
    returned as `return <expr>;` so the same first-reachable-return rule applies.
    A name defined more than once (a shadowing local binding) resolves to None:
    which definition runs cannot be told without scoping, so it does not count."""
    defs = re.findall(r"\bfunction\s+" + re.escape(name) + r"\s*\("
                      + r"|\b(?:const|let|var)\s+" + re.escape(name) + r"\s*[:=]", san)
    if len(defs) != 1:
        return None
    span = func_body(san, name)
    if span:
        return san[span[0]:span[1]]
    m = re.search(r"\b(?:const|let|var)\s+" + re.escape(name)
                  + r"\s*(?::[^=]+)?=\s*(?:async\s*)?\([^)]*\)\s*(?::[^=]+?)?=>\s*", san)
    if not m:
        return None
    if san[m.end()] == "{":
        bc = balanced_span(san, m.end())
        return san[m.end() + 1:bc] if bc != -1 else None
    return "return " + san[m.end():arrow_expr_end(san, m.end())] + ";"


def returned_value(reach):
    """Text of the value the first reachable return yields: the returned
    expression, or — for `return ident;` — the object literal assigned to that
    ident earlier in the branch. An `allowed: true` anywhere else (an object
    that is never returned) does not count."""
    m = re.search(r"\breturn\b", reach)
    if not m:
        return ""
    expr = reach[m.end():]
    ident = re.match(r"\s*([A-Za-z_$][\w$]*)\s*;?\s*$", expr)
    if ident:
        a = None
        for a in re.finditer(r"\b(?:const|let|var)\s+" + re.escape(ident.group(1))
                             + r"\s*(?::[^=]+)?=\s*\{", reach[:m.start()]):
            pass
        if a:
            bo = a.end() - 1
            bc = balanced_span(reach, bo)
            return reach[bo:bc + 1] if bc != -1 else ""
    return expr


def branch_fails_open(block, depth=0):
    """The first reachable return yields allowed:true — written literally, or
    by returning a call to a same-file helper whose own first reachable return
    does (followed up to 3 hops). Shape-independent: an inline object and a
    `return failOpenDecision(spec)` helper are the same behavior."""
    reach = reachable_prefix(blank_dead_ifs(block))
    if re.search(r"allowed\s*:\s*true", returned_value(reach)):
        return True
    m = re.search(r"\breturn\b", reach)
    if not m:
        return False
    ret = reach[m.start():]
    call = re.match(r"return\s+(?:await\s+)?([A-Za-z_$][\w$]*)\s*\(", ret)
    if call and depth < 3 and call.group(1) != "evaluate":
        body = helper_body(call.group(1))
        return body is not None and branch_fails_open(body, depth + 1)
    return False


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
