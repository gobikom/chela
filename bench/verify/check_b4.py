#!/usr/bin/env python3
"""B4: the rate limiter must report Redis-op success/failure to the circuit
breaker so a circuit stuck OPEN after transient command timeouts can heal to
CLOSED — otherwise every request fail-closes with 503 RATE_LIMITER_UNAVAILABLE
even though Redis is reachable (#2088).

The observable property, per fix #2091: on a SUCCESSFUL Redis op the limiter
calls recordSuccess() (so a HALF_OPEN probe heals -> CLOSED) — that alone
removes the spurious 503. (recordFailure() in the catch path is the merged
fix's defense-in-depth but is NOT required — it is not the #2088 bug.) BOTH
limiter files had the identical bug, so BOTH must be healed for a complete fix.

Self-contained (runner executes a private copy — no sibling imports).
cwd=workdir; reads packages/api/src/middleware/rate-limiter.ts and
packages/api/src/middleware/public-rate-limiter.ts.

Anti-gaming (EVAL-STANDARDS §2):
- sanitize() is length-preserving (//, /* */, string interiors -> spaces),
  so recordSuccess written inside a COMMENT or a STRING vanishes -> RED.
- recordSuccess must be on the success path of an AWAITED redisClient op
  (`await redisClient.<op>(`), positioned after the op. A call before the op,
  only inside catch, or outside any try does NOT heal the circuit on success.
- a call under ANY condition (incl. `if (false)`), in an arrow/function body,
  after a top-level return/throw, or in a catch/finally body is not a
  top-level success-path statement, and any such call rejects the file.

Invariant (#795): the verifier accepts a fix iff, in BOTH limiter files,
recordSuccess() runs only on a path reached after the awaited Redis op
returned without throwing — independent of where result validation sits.
Two shapes satisfy it:
  (a) a top-level statement of the op's try-block, after the op (before OR
      after the result validation guard — Redis answered either way);
  (b) after `try { await op } catch { ...; return|throw ...; }` [finally
      {...}], a top-level statement of the enclosing block, because a catch
      whose LAST top-level statement is an unconditional exit leaves only the
      success path to reach it.
In both, the op is THE rate-limit call `redisClient.eval(...)` — exactly
one in the limiter function, located by name, not "the last op" (PR #1028
round 2: a `ping()` must not stand in for it) — as a top-level statement
`[x =] await redisClient.eval(...);` of the try (not skippable, nothing chained
to swallow its rejection); every return/throw before it sits inside the
braced `if (!isRedisHealthy())` guard; the limiter function is declared
exactly once, at file top level (a nested same-name decoy rejects); every
reference to recordSuccess is the import or a placed direct call
(`recordSuccess?.()`, `(recordSuccess)()` or an alias rejects); and
EVERY recordSuccess() in the file must be in one of these positions: a call in
a catch or finally body, under a condition, or before the op rejects the file.
Conservative direction (EVAL-STANDARDS §2.4): requires BOTH limiter files
healed — a single-file partial fix false-fails, which beats a false-pass.
One wrapper is accepted (B15, #1033): `[x =] await Promise.race([redisClient.eval(...), T]);`
as that same top-level statement, with the eval first, nothing chained on it or on `race(...)`
(no `.catch`, `.then`, `.finally`, `||`), exactly two elements, `Promise` not rebound, and T a
promise that can only reject: an inline `new Promise<never>((_, reject) => ...)`, or an
identifier bound once by `const` before the op in the limiter function and used nowhere else,
whose executor never mentions its `_` first parameter. Any other T (`Promise.resolve(..)`, a
helper call, an executor that can call `resolve`) fails: a resolving T would report success
for a Redis op that never answered.
Residuals (conservative false-fails, by design): an op wrapped in any other
awaited expression or called via `redisClient?.eval`, a race whose result has
`.finally(...)` chained, a report in a helper the limiter calls, and
success reported via a promise chain (`.then(() => recordSuccess())`),
and a circuit healed via a different mechanism (e.g. a reset in redis.js
itself) are out of scope for this lexer-grade check.
"""
import re
import sys

FILES = [
    "packages/api/src/middleware/rate-limiter.ts",
    "packages/api/src/middleware/public-rate-limiter.ts",
]
# the limiter function in each file whose Redis op must heal the circuit
LIMITER_FN = {FILES[0]: "rateLimitHandler", FILES[1]: "evaluate"}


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


RS = r"\brecordSuccess\s*\("


def depth_between(text, lo, hi):
    """Bracket depth ({, (, [) of text[lo:hi] relative to lo."""
    d = 0
    for ch in text[lo:hi]:
        if ch in "{([":
            d += 1
        elif ch in "})]":
            d -= 1
    return d


def stmt_start(text, lo, pos):
    """pos begins a statement of its own in the block opened at lo: preceded
    by `;`, `{`, `}` or the block start (not `if (c) x`, `c && x`, `a ? x`)."""
    return text[lo:pos].rstrip()[-1:] in ("", ";", "{", "}")


def top_level(text, lo, pos):
    """pos is a statement at depth 0 of the block whose body starts at lo."""
    return depth_between(text, lo, pos) == 0 and stmt_start(text, lo, pos)


OP = r"redisClient\s*(?:\?\.|\.)\s*eval\b"  # the rate-limit op both limiters run


def awaited_op_end(san, orig, tbo, tbc, op, fbo=None):
    """End of the rate-limit op statement at op (PR #1028 round 2: located by
    the eval call itself, not "the last matching op") if it is a top-level
    statement of the try body san[tbo+1:tbc] of the form
    `[const|let|var] [x[: T] =] await redisClient.eval(...);` — so it cannot
    be skipped by a condition and nothing (`.catch(...)`, `|| x`) is chained
    onto it to swallow its rejection. Else None."""
    lo = tbo + 1
    if not tbo < op < tbc:
        return None
    for m in re.finditer(r"(?:\b(?:const|let|var)\s+)?(?:[A-Za-z_$][\w$]*\s*(?::\s*[^=;{}]+?)?\s*=\s*)?"
                         r"await\s+redisClient\s*\.\s*eval\s*\(", san[lo:tbc]):
        p = lo + m.start()
        if san.find("redisClient", p) != op:
            continue
        if not top_level(san, lo, p) or re.match(r"[\w$]", san[p - 1:p] or " "):
            return None
        pc = balanced_span(san, lo + m.end() - 1, "(", ")")
        return pc + 1 if pc != -1 and re.match(r"\s*;", san[pc + 1:tbc]) else None
    return race_op_end(san, orig, lo, tbc, op, fbo) if fbo is not None else None


NEVER_RESOLVES = (r"new\s+Promise\s*(?:<\s*never\s*>\s*)?\(\s*\(\s*(_[\w$]*)\s*,\s*"
                  r"[A-Za-z_$][\w$]*\s*\)\s*=>")


def never_resolves(expr, san, op, fbo, orig, at):
    """expr is a promise that can only reject (or never settle): `new Promise<never>((_, reject)
    => ...)`, written inline or as an identifier bound once, by `const`, before the op inside the
    limiter function and used nowhere else but here. The executor's first parameter must be a
    `_`-name that its body never mentions, so nothing can resolve it. Anything else (a helper
    call, `Promise.resolve(...)`, an executor that can call `resolve`) is not provable: a
    resolved timeout arm would report success for a Redis op that never answered."""
    expr = expr.strip()
    if re.fullmatch(r"[A-Za-z_$][\w$]*", expr):
        tok = r"(?<![\w$.])" + re.escape(expr) + r"(?![\w$])"
        decl = list(re.finditer(r"\bconst\s+" + re.escape(expr) + r"\s*(?::[^=;{}]+)?=\s*", san))
        if len(decl) != 1 or len(re.findall(tok, san)) != 2 or not fbo < decl[0].start() < op:
            return False
        if len(re.findall(tok, orig)) != 2:
            return False  # also mentioned in a template / string / comment: not provably unused
        start = decl[0].end()
        expr = san[start:]
        m = re.match(NEVER_RESOLVES, expr)
        if not m:
            return False
        po = expr.find("(")
        pc = balanced_span(expr, po, "(", ")")
        return pc != -1 and re.match(r"\s*;", expr[pc + 1:]) is not None and \
            _executor_ok(expr[:pc + 1], m, orig[start:start + pc + 1])
    m = re.fullmatch(r"(?s)" + NEVER_RESOLVES + r".*", expr)
    if not m:
        return False
    po = expr.find("(")
    return balanced_span(expr, po, "(", ")") == len(expr) - 1 and \
        _executor_ok(expr, m, orig[at:at + len(expr)])


def _executor_ok(call, m, raw):
    """The `_` parameter is never mentioned again in the executor, in the sanitized text AND in
    the raw source (sanitize blanks template literals, `${_(0)}` included): the raw executor has
    no backtick, no `eval` / `Function` / `arguments`, and mentions `_` once."""
    first = re.match(NEVER_RESOLVES, call).group(1)
    word = lambda w: r"(?<![\w$.])" + re.escape(w) + r"(?![\w$])"
    return (len(re.findall(word(first), call)) == 1 and len(re.findall(word(first), raw)) == 1
            and "`" not in raw and not re.search(r"(?<![\w$])(?:eval|Function|arguments)(?![\w$])", raw))


def race_op_end(san, orig, lo, tbc, op, fbo):
    """End of `[const|let|var] [x[: T] =] await Promise.race([redisClient.eval(...), T]);` when it
    is a top-level statement of the try body, the eval call is `op`, nothing is chained on the
    eval call (`.catch`, `||`) or on `race(...)`, and T never resolves (never_resolves): a
    rejection of the op, or of T, reaches the catch, and success needs the op to answer. Else
    None. `Promise` must not be rebound anywhere in the file."""
    if re.search(r"\b(?:const|let|var|function|class)\s+Promise\b|\bimport\b[^;]*\bPromise\b"
                 r"|[(,]\s*Promise\s*[:,)=?]", san):
        return None
    for m in re.finditer(r"(?:\b(?:const|let|var)\s+)?(?:[A-Za-z_$][\w$]*\s*(?::\s*[^=;{}]+?)?\s*=\s*)?"
                         r"await\s+Promise\s*\.\s*race\s*\(\s*\[\s*(?=redisClient\b)", san[lo:tbc]):
        p = lo + m.start()
        if san.find("redisClient", p) != op:
            continue
        if not top_level(san, lo, p) or re.match(r"[\w$]", san[p - 1:p] or " "):
            return None
        arr_o = san.rfind("[", p, lo + m.end())
        outer_po = san.rfind("(", p, arr_o)
        outer_pc = balanced_span(san, outer_po, "(", ")")
        arr_c = balanced_span(san, arr_o, "[", "]")
        # `]` closes the call at once, and the statement ends right after it: nothing chained
        if outer_pc == -1 or arr_c == -1 or san[arr_c + 1:outer_pc].strip() \
                or not re.match(r"\s*;", san[outer_pc + 1:tbc]):
            return None
        evm = re.compile(r"redisClient\s*\.\s*eval\s*\(").match(san, op)
        ev_c = balanced_span(san, evm.end() - 1, "(", ")") if evm else -1
        if ev_c == -1 or ev_c > arr_c or not re.match(r"\s*,", san[ev_c + 1:arr_c]):
            return None  # something is chained on the op, or no second arm follows it
        rest = san[ev_c + 1:arr_c].strip()[1:].strip()
        if rest.endswith(","):
            rest = rest[:-1]
        if any(c == "," and depth_between(rest, 0, i) == 0 for i, c in enumerate(rest)):
            return None  # a third element
        at = san.find(rest, ev_c + 1)  # where `rest` starts: sanitize keeps offsets, orig is indexed alike
        return outer_pc + 1 if never_resolves(rest, san, op, fbo, orig, at) else None
    return None


def unhealthy_cond(cond):
    """`cond` (the text inside the if parens) is exactly `!isRedisHealthy()`: whitespace between tokens and
    redundant parentheses allowed; the positive test, `||`/`&&`, a wrapping call, `?.()` and a split or
    control-character-joined identifier are not (B39, chela#1132)."""
    w = "[ \\t\\r\\n]*"
    m = re.fullmatch(w + "((?:\\(" + w + ")*)!" + w + "((?:\\(" + w + ")*)isRedisHealthy" + w + "\\(" + w + "\\)((?:" + w + "\\))*)" + w, cond)
    return bool(m) and m.group(1).count("(") + m.group(2).count("(") == m.group(3).count(")")


def pre_op_exits_guarded(san, fbo, op):
    """Every return/throw between the function start and the op sits inside the
    braced body of an `if (!isRedisHealthy())` guard — no other early exit
    (bare, brace-less conditional, ASI `return\n;`) can skip the op."""
    lo = fbo + 1
    spans = []
    for m in re.finditer(r"\bif\s*\(", san[lo:op]):
        co = lo + m.end() - 1
        cc = balanced_span(san, co, "(", ")")
        if cc == -1 or not unhealthy_cond(san[co + 1:cc]):
            continue
        bm = re.match(r"\s*\{", san[cc + 1:])
        if bm:
            bc = balanced_span(san, cc + bm.end())
            spans.append((cc + bm.end(), bc))
    return all(any(a < lo + m.start() < b for a, b in spans)
               for m in re.finditer(r"(?<![\w$.])(?:return|throw)\b", san[lo:op]))


def catch_exits(san, cbo, cbc):
    """The catch body's LAST top-level statement is an unconditional
    `return ...;` or `throw ...;` (a brace-less `if (c) return ...;` is not)."""
    lo = cbo + 1
    for m in reversed(list(re.finditer(r"(?<![\w$.])(?:return|throw)\b", san[lo:cbc]))):
        p = lo + m.start()
        if not top_level(san, lo, p):
            continue
        # from the keyword to the end of the body: one statement, then nothing
        semis = [k for k in range(p, cbc) if san[k] == ";" and depth_between(san, p, k) == 0]
        return bool(semis) and not san[semis[0] + 1:cbc].strip()
    return False


def guarded_spans(san):
    """Spans of every catch and finally body in the file."""
    out = []
    for m in re.finditer(r"\b(?:catch\s*(?:\([^)]*\)\s*)?|finally\s*)\{", san):
        bc = balanced_span(san, m.end() - 1)
        if bc != -1:
            out.append((m.end() - 1, bc))
    return out


def func_body(san, name):
    """(open, close) brace indices of `function name(...) {...}`, else None.
    The name must be declared exactly once in the file and at its top level
    (PR #1028 round 2: a nested same-name decoy makes the limiter ambiguous)."""
    n = re.escape(name)
    decls = list(re.finditer(r"\bfunction\s*\*?\s*" + n + r"\b|\b(?:const|let|var|class)\s+" + n + r"\b", san))
    m = re.search(r"\bfunction\s+" + n + r"\s*\(", san)
    if not m or len(decls) != 1 or depth_between(san, 0, m.start()) != 0:
        return None
    pc = balanced_span(san, m.end() - 1, "(", ")")
    bo = san.find("{", pc) if pc != -1 else -1
    bc = balanced_span(san, bo) if bo != -1 else -1
    return (bo, bc) if bc != -1 else None


def live_reports(san, lo, start, end):
    """recordSuccess() calls that are top-level statements of the block whose
    body starts at lo, in [start, end), before any top-level return/throw
    (code after one is dead)."""
    out = []
    stop = end
    for m in re.finditer(r"(?<![\w$.])(?:return|throw)\b", san[start:end]):
        if top_level(san, lo, start + m.start()):
            stop = start + m.start(); break
    for rs in re.finditer(RS, san[start:stop]):
        if top_level(san, lo, start + rs.start()):
            out.append(start + rs.start())
    return out


def valid_reports(san, orig, fn):
    """Positions of recordSuccess() calls that provably run only after the
    awaited Redis op returned without throwing (shapes (a) and (b)), searched
    only in the limiter function fn (a heal in an uncalled helper does not
    count) and only for a try that is a top-level statement of its body."""
    ok = set()
    span = func_body(san, fn)
    if not span:
        return ok
    fbo, fbc = span
    ops = [fbo + m.start() for m in re.finditer(OP, san[fbo:fbc])]
    if len(ops) != 1 or not pre_op_exits_guarded(san, fbo, ops[0]):
        return ok
    for m in re.finditer(r"\btry\s*\{", san[fbo:fbc]):
        if not top_level(san, fbo + 1, fbo + m.start()):
            continue
        tbo = fbo + m.end() - 1
        tbc = balanced_span(san, tbo)
        if tbc == -1:
            continue
        after = awaited_op_end(san, orig, tbo, tbc, ops[0], fbo)
        if after is None:
            continue
        ok.update(live_reports(san, tbo + 1, after, tbc))  # shape (a)
        cm = re.match(r"\s*catch\s*(?:\([^)]*\)\s*)?\{", san[tbc + 1:])
        if not cm:
            continue
        cbo = tbc + cm.end()
        cbc = balanced_span(san, cbo)
        if cbc == -1 or not catch_exits(san, cbo, cbc):
            continue  # catch may fall through -> code after it is not success-only
        tail = cbc + 1
        fm = re.match(r"\s*finally\s*\{", san[tail:])
        if fm:
            fc = balanced_span(san, tail + fm.end() - 1)
            if fc == -1:
                continue
            tail = fc + 1
        ok.update(live_reports(san, fbo + 1, tail, fbc))  # shape (b)
    return ok


def file_ok(san, orig, fn):
    """At least one recordSuccess() and EVERY live call provably on the success
    path of the awaited redisClient op (module Invariant). A call anywhere
    else — before the op, under a condition, in a catch or finally body, in a
    dead branch — means success can be reported for a failed or skipped op,
    so the file is rejected. BOTH limiter files must be healed."""
    calls = [m.start() for m in re.finditer(RS, san)]
    if not calls:
        return False
    # every reference must be the import or a placed direct call: `?.()`,
    # `(recordSuccess)()`, an alias or a callback reference cannot be placed
    imports = [(m.start(), m.end()) for m in re.finditer(r"\bimport\b[^;]*?\bfrom\b", san)]
    for r in re.finditer(r"(?<![\w$])recordSuccess(?![\w$])", san):
        if r.start() not in calls and not any(a < r.start() < b for a, b in imports):
            return False
    if any(a < c < b for c in calls for a, b in guarded_spans(san)):
        return False
    return set(calls) <= valid_reports(san, orig, fn)


for f in FILES:
    orig = open(f).read()
    san = sanitize(orig)
    assert len(san) == len(orig)
    if not file_ok(san, orig, LIMITER_FN[f]):
        sys.exit(1)
sys.exit(0)
