#!/usr/bin/env python3
"""S3: the public rate limiter must FAIL OPEN on a Redis outage — evaluate()
returns allowed:true on BOTH the !isRedisHealthy() branch and the catch branch.
Issue sampleapp#2093, fix @7698a26e5 (PR #2095).

For each outage branch, EVERY return up to and including the first
unconditional one (a top-level statement, not the body of a brace-less
if/else) must yield allowed:true, and that unconditional return must exist
(PR #1028 round 1): `if (c) return OPEN; return CLOSED;` and a branch that
can fall through are rejected; `return {allowed:false}; return {allowed:true};`
is rejected by its first return. A returned top-level ternary needs both arms
open; a top-level `||` / `&&` / `??` picks its value at runtime and is rejected.
- dead `if (false)`/`if (never)` bodies inside the branch are blanked first
  (closes the in-branch dead-code spoof), reusing the dead-region approach.

Anti-gaming: sanitize strips comments/strings; brace-scoped branches; the first
reachable return is the only one that counts.

Helper shape (chela#766): `return failOpenDecision(spec)` counts when the
same-file helper itself fails open by the same rules (followed up to
3 hops, same rules). A helper that returns allowed:false, is not defined in
the file, or is defined more than once (shadowed), does not. `allowed: true`
counts only in the value a return yields (the returned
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


def arrow_expr_end(text, i):
    """End of an expression-bodied arrow starting at text[i]: the first `;`,
    `,` or closing bracket at depth 0, or a newline at depth 0 (ASI) unless the
    expression continues across it — a method chain or a binary/ternary
    operator at either end of the line break (#803, same rule as b3 expr_end)."""
    depth, n, start = 0, len(text), i
    while i < n:
        c = text[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return i
            depth -= 1
        elif depth == 0 and c in ";,":
            return i
        elif depth == 0 and c == "\n" and text[start:i].strip():
            nxt = text[i:].lstrip()[:1]
            prv = text[start:i].rstrip()[-1:]
            if nxt not in tuple(".?:+-*/|&") and prv not in tuple("=+-*/|&?:,(."):
                return i
        i += 1
    return n


def param_lists(text):
    """Text of every function / arrow parameter list in text."""
    out = []
    for m in re.finditer(r"\bfunction\b\s*[\w$]*\s*\(|\(", text):
        po = m.end() - 1
        pc = balanced_span(text, po, "(", ")")
        if pc == -1:
            continue
        if m.group(0) == "(" and not re.match(r"\s*(?::[^;{}()]*(?:\([^()]*\)[^;{}()]*)*)?=>", text[pc + 1:]):
            continue  # a call or a grouping, not an arrow's params
        out.append(text[po + 1:pc])
    return out


def binding_count(name):
    """Bindings of name in san, in every form (#803): function and
    const/let/var declarations, destructuring patterns, parameters (incl. a
    bare `name =>` arrow param), catch bindings and imports (incl. `x as
    name`). Over-counting (e.g. a `{ name: T }` type annotation) only resolves
    the helper to None — the conservative direction."""
    n = re.escape(name)
    count = len(re.findall(r"\bfunction\s+" + n + r"\s*\(|\b(?:const|let|var)\s+" + n + r"\s*[:=]", san))
    for d in re.finditer(r"\b(?:const|let|var)\s*([{\[])", san):
        # balanced, so a pattern with defaults (`{ name = other }`) counts too
        close = balanced_span(san, d.end() - 1, d.group(1), "}" if d.group(1) == "{" else "]")
        if close != -1 and re.search(r"(?<![\w$.])" + n + r"(?![\w$])", san[d.end():close]):
            count += 1
    count += len(re.findall(r"\bcatch\s*\(\s*" + n + r"\s*[):]", san))
    count += len(re.findall(r"\bimport\b[^;]*(?<![\w$])" + n + r"(?![\w$])[^;]*\bfrom\b", san))
    count += len(re.findall(r"(?<![\w$.])" + n + r"\s*=>", san))
    for params in param_lists(san):
        if re.search(r"(?:^|[,(\[{]|\.\.\.)\s*" + n + r"\s*(?:[?:=,)}\]]|$)", params):
            count += 1
    return count


def helper_body(name):
    """Body of a same-file helper `function name(...) {...}` or
    `const name = (...) => {...}` / `=> ({...})`. An expression-bodied arrow is
    returned as `return <expr>;` so the same return rules apply.
    A name bound more than once, in any binding form (a shadowing local, a
    parameter, a catch binding, an import), resolves to None: which binding
    runs cannot be told without scoping, so it does not count. The count is
    file-wide, not scoped to the call: a same-named binding in an unrelated
    function also rejects (a conservative false-fail, documented in PR #1028)."""
    if binding_count(name) != 1:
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


def stmt_end(text, i):
    """Index just past the `;` ending the statement that starts at i (depth 0)."""
    depth, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == ";" and depth == 0:
            return i + 1
        i += 1
    return n


def top_level(expr, pred):
    """Indices i at bracket depth 0 of expr where pred(expr, i) holds."""
    depth, out = 0, []
    for i, c in enumerate(expr):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif depth == 0 and pred(expr, i):
            out.append(i)
    return out


def strip_parens(expr):
    expr = expr.strip().rstrip(";").strip()
    while expr.startswith("(") and balanced_span(expr, 0, "(", ")") == len(expr) - 1:
        expr = expr[1:-1].strip()
    return expr


def open_literal(expr):
    """expr is EXACTLY an object literal of plain entries (`IDENT: value` or
    shorthand `IDENT`) that sets `allowed` once, to `true` — no spread, quoted /
    computed key, `__proto__`, regex/division or comma-expression value, and
    nothing after the closing brace (`{...}.actual`). PR #1028 round 2: only a
    shape that provably yields allowed:true counts."""
    expr = strip_parens(expr)
    if not expr.startswith("{") or balanced_span(expr, 0) != len(expr) - 1 or "/" in expr:
        return False
    inner, allowed = expr[1:-1], []
    cuts = [-1] + top_level(inner, lambda e, i: e[i] == ",") + [len(inner)]
    for lo, hi in zip(cuts, cuts[1:]):
        entry = inner[lo + 1:hi].strip()
        if not entry:
            if hi == len(inner):
                continue  # trailing comma
            return False
        m = re.fullmatch(r"([A-Za-z_$][\w$]*)\s*(?::\s*(.+))?", entry, re.S)
        if not m or m.group(1) == "__proto__":
            return False
        if m.group(1) == "allowed":
            allowed.append((m.group(2) or "").strip())
    return allowed == ["true"]


def value_open(expr, before):
    """The returned expression provably yields allowed:true: an open literal
    (open_literal), a `const` identifier bound once to one, or a ternary
    whose arms are EACH exactly one of those (no nested ternary, call,
    spread or comma in an arm). `||` / `&&` / `??` and anything else reject."""
    expr = strip_parens(expr)
    q = top_level(expr, lambda e, i: e[i] == "?" and e[i + 1:i + 2] not in ("?", ".") and e[i - 1:i] != "?")
    if q:
        nest, j = 0, q[0] + 1
        for j in top_level(expr, lambda e, i: e[i] in "?:"):
            if j <= q[0]:
                continue
            if expr[j] == "?":
                nest += 1
            elif nest:
                nest -= 1
            else:
                arms = (expr[q[0] + 1:j], expr[j + 1:])
                return all(not top_level(strip_parens(x), lambda e, i: e[i] in "?,")
                           and arm_open(x, before) for x in arms)
        return False
    return arm_open(expr, before)


def arm_open(expr, before):
    expr = strip_parens(expr)
    if open_literal(expr):
        return True
    if not re.fullmatch(r"[A-Za-z_$][\w$]*", expr):
        return False
    tok = r"(?<![\w$.])" + re.escape(expr) + r"(?![\w$])"
    decl = list(re.finditer(r"\bconst\s+" + re.escape(expr) + r"\s*(?::[^=]+)?=\s*\{", before))
    if len(decl) != 1 or len(re.findall(tok, before)) != 1:
        return False  # not a single const binding, or the name is used / rebound elsewhere
    bo = decl[0].end() - 1
    bc = balanced_span(before, bo)
    return bc != -1 and re.match(r"\s*;", before[bc + 1:]) is not None and open_literal(before[bo:bc + 1])


def return_open(text, start, depth):
    """The return statement at text[start] yields an open decision: literally,
    or via `return helper(...)` whose own branch fails open (up to 3 hops)."""
    end = stmt_end(text, start)
    expr = text[start + len("return"):end]
    if value_open(expr, text[:start]):
        return True
    call = re.match(r"\s*(?:await\s+)?([A-Za-z_$][\w$]*)\s*\([^;]*\)\s*;?\s*$", expr)
    if call and depth < 3 and call.group(1) != "evaluate":
        body = helper_body(call.group(1))
        return body is not None and branch_fails_open(body, depth + 1)
    return False


def branch_fails_open(block, depth=0):
    """Every return up to and including the first unconditional one (a
    statement at the block's top level, not the body of a brace-less
    if/else) yields allowed:true, and such a return exists — so no runtime
    path through the branch returns closed or falls through (PR #1028
    round 1: `if (c) return OPEN; return CLOSED;` is closed when !c)."""
    text = blank_dead_ifs(block)
    seen = False
    rets = list(re.finditer(r"(?<![\w$.])return\b", text))
    for m in rets:
        if not return_open(text, m.start(), depth):
            return False
        seen = True
        prev = text[:m.start()].rstrip()
        if text[:m.start()].count("{") == text[:m.start()].count("}") and \
                (not prev or prev[-1] in ";{}") and not re.search(r"\belse\s*$", prev):
            # a throw before it fails the branch on some path (PR #1028 round 2)
            return not re.search(r"(?<![\w$.])throw\b", text[:m.start()])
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
