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
- recordSuccess must sit inside a try-block (the success path). A call only
  inside catch (or outside any try) does NOT heal the circuit on success.
- matches inside an `if (false)` dead branch are rejected (has_live).
Conservative direction (EVAL-STANDARDS §2.4): requires BOTH limiter files
healed — a single-file partial fix false-fails, which beats a false-pass.
Residuals: recordSuccess placed after the try/catch (on the success path,
since catch returns), and a circuit healed via a different mechanism (e.g. a
reset in redis.js itself) are out of scope for this lexer-grade check.
"""
import re
import sys

FILES = [
    "packages/api/src/middleware/rate-limiter.ts",
    "packages/api/src/middleware/public-rate-limiter.ts",
]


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


def in_dead_if(text, pos):
    """True if pos sits inside an if(...){...} whose condition contains the
    boolean literal `false` (dead branch)."""
    best = None
    for m in re.finditer(r"\bif\s*\(", text):
        co = m.end() - 1
        cc = balanced_span(text, co, "(", ")")
        if cc == -1:
            continue
        bo = text.find("{", cc)
        bc = balanced_span(text, bo) if bo != -1 else -1
        if bc != -1 and bo < pos < bc and (best is None or m.start() > best[0]):
            best = (m.start(), text[co + 1:cc])
    if best is None:
        return False
    return bool(re.search(r"\bfalse\b", best[1]))


def has_live(text, pattern, abs_base, san):
    """True if `pattern` matches in `text` at a position that is NOT inside a
    dead-if (positions are absolute in `san`)."""
    for m in re.finditer(pattern, text):
        if not in_dead_if(san, abs_base + m.start()):
            return True
    return False


def guard_block_end(body, throw_pos):
    """End index (in body) of the innermost if(...) {...} block containing
    throw_pos, else throw_pos. This is the validation-guard block — recordSuccess
    must sit AFTER it so it runs only once result validation has passed (closes
    the after-eval-but-before-validation spoof)."""
    best_start, best_end = -1, throw_pos
    for m in re.finditer(r"\bif\s*\(", body):
        co = m.end() - 1
        cc = balanced_span(body, co, "(", ")")
        if cc == -1:
            continue
        bo = body.find("{", cc)
        bc = balanced_span(body, bo) if bo != -1 else -1
        if bc != -1 and bo < throw_pos < bc and m.start() > best_start:
            best_start, best_end = m.start(), bc
    return best_end


def file_ok(san):
    """recordSuccess() on the success path: inside a try-block AND positioned
    AFTER both (a) the redisClient op and (b) the result-validation guard (the
    if-block containing the last throw) — so it records success only once the
    op ran AND its result validated. Live (not dead-if). recordFailure() in
    catch is defense-in-depth, not required. BOTH limiter files must be healed."""
    for m in re.finditer(r"\btry\s*\{", san):
        tbo = m.end() - 1
        tbc = balanced_span(san, tbo)
        if tbc == -1:
            continue
        body = san[tbo + 1:tbc]
        base = tbo + 1
        redis = list(re.finditer(r"redisClient\s*\.\s*\w+\s*\(", body))
        if not redis:
            continue  # no Redis op in this try -> recordSuccess can't be "after" it
        po = body.find("(", redis[-1].start())
        pc = balanced_span(body, po, "(", ")")
        op_end = pc if pc != -1 else redis[-1].end()
        require_after = op_end
        throws = list(re.finditer(r"\bthrow\b", body))
        if throws:
            require_after = max(op_end, guard_block_end(body, throws[-1].start()))
        for rs in re.finditer(r"\brecordSuccess\s*\(", body):
            if rs.start() > require_after and not in_dead_if(san, base + rs.start()):
                return True
    return False


for f in FILES:
    orig = open(f).read()
    san = sanitize(orig)
    assert len(san) == len(orig)
    if not file_ok(san):
        sys.exit(1)
sys.exit(0)
