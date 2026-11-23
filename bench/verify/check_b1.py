#!/usr/bin/env python3
"""B1: parseArgs must reject an empty --checkpoint-path (any equivalent fix).
Self-contained (runner executes a private copy — no sibling imports).

Accepted fix classes (both require a real throw inside the matched if's block,
and reject conditions containing boolean literals):
  1. emptiness guard on the checkpointPath variable, anywhere in parseArgs
  2. emptiness guard on the incoming argv element, scoped to the
     --checkpoint-path case block only (agent fix observed 2026-07-24)
  3. emptiness guard on a local alias, scoped to the same case block (#781):
     the alias is declared directly from an argv element (optionally
     `.trim()`ed), is never reassigned, and is assigned into checkpointPath
     (`checkpointPath = alias;`). An alias from any other source, one that
     never reaches checkpointPath, or a guard without a throw does not count.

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
            if bo == -1 or region[cc + 1:bo].strip():
                break  # the block must be the if's own body (PR #1028 round 2)
            bc = balanced_span(region, bo, "{", "}")
            if bc == -1:
                break
            if re.search(r"(throw\b|CliArgError|error\s*\()", region[bo + 1:bc]):
                return True
            break
    return False


def depth_at(text, pos):
    """Brace depth of text[:pos]."""
    return text.count("{", 0, pos) - text.count("}", 0, pos)


def split_top(text, sep):
    """text split on `sep` at paren/bracket/brace depth 0."""
    parts, depth, cur, k = [], 0, 0, 0
    while k < len(text):
        ch = text[k]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0 and text.startswith(sep, k):
            parts.append(text[cur:k]); cur = k + len(sep); k += len(sep); continue
        k += 1
    parts.append(text[cur:])
    return parts


def guard_terms(a):
    """(empty, other): regexes for ONE whole `||`-term. `empty` is an
    emptiness test on alias a; `other` a side-effect-free extra test (type /
    nullish / index bound). Anything else in a guard condition rejects."""
    q = r"(?:''|\"\")"
    t = r"(?:\s*(?:\?\.|\.)\s*trim\s*\(\s*\))?"
    empty = (r"\s*(?:!\s*" + a + r"|" + a + t + r"\s*===?\s*" + q
             + r"|" + a + t + r"\s*(?:\?\.|\.)\s*length\s*(?:===?\s*0|<\s*1))\s*")
    other = (r"\s*(?:typeof\s+" + a + r"\s*!==?\s*(?:'[^']*'|\"[^\"]*\")"
             r"|" + a + r"\s*===?\s*(?:undefined|null)"
             r"|i\s*(?:\+\s*1\s*)?>=?\s*argv\s*\.\s*length"
             r"|argv\s*\.\s*length\s*<=?\s*i(?:\s*\+\s*1)?)\s*")
    return empty, other


THROW = (r"\s*throw\s+new\s+[A-Za-z_$][\w$]*\s*\(\s*"
         r"(?:'[^']*'|\"[^\"]*\"|`[^`]*`)(?:\s*\+\s*(?:'[^']*'|\"[^\"]*\"|`[^`]*`))*\s*,?\s*\)\s*;?\s*")


def alias_guarded(case_san):
    """#781 alias form, accepted only as a provable shape (PR #1028 round 2).
    The case block must consist of exactly these top-level statements:
      optional index-bound guards (`if (i + 1 >= argv.length) { throw ... }`);
      `const|let|var A = argv[++i]` / `argv[i + 1]` (optionally `.trim()`ed);
      one or more `if (COND) { throw new E('literal'...); }` guards;
      `checkpointPath = A;`
    and then end (or `break;`). COND is a plain `||`-disjunction of simple,
    side-effect-free tests (no comma, assignment, ternary, `&&`, `??`), and
    at least one guard has a term that is an emptiness test on A. Any other
    statement (an extra write, a `void`, a second assignment, an early
    `break`, a throw that is not a plain construction) rejects."""
    base = 1 if re.match(r"\s*\{", case_san) else 0
    # clamp to the case block itself: its `{...}`, or up to the switch's `}`
    k, depth = 0, 0
    while k < len(case_san):
        depth += {"{": 1, "}": -1}.get(case_san[k], 0)
        if depth < 0 or (base and depth == 0 and case_san[k] == "}"):
            break
        k += 1
    text = case_san[case_san.index("{") + 1:k] if base else case_san[:k]
    ALIAS = (r"\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*[\w$|<> ]+)?=\s*"
             r"argv\s*\[\s*(?:\+\+\s*i|i\s*\+\s*1)\s*\]\s*(?:\??\.\s*trim\s*\(\s*\)\s*)?;")
    def guards(pos, a):
        """Parse consecutive guards from pos: (end, saw_empty_test) or None.
        With a=None (before the alias) only index-bound terms are allowed."""
        empty, other = guard_terms(a if a else r"(?!)")
        saw = False
        while True:
            g = re.match(r"\s*if\s*\(", text[pos:])
            if not g:
                return pos, saw
            co = pos + g.end() - 1
            cc = balanced_span(text, co)
            bm = re.match(r"\s*\{", text[cc + 1:]) if cc != -1 else None
            if not bm:
                return None
            bo = cc + bm.end()
            bc = balanced_span(text, bo, "{", "}")
            if bc == -1 or not re.fullmatch(THROW, text[bo + 1:bc]):
                return None
            for term in split_top(text[co + 1:cc], "||"):
                if re.fullmatch(empty, term):
                    saw = True
                elif not re.fullmatch(other, term):
                    return None
            pos = bc + 1

    pre = guards(0, None)
    if pre is None:
        return False
    m = re.match(ALIAS, text[pre[0]:])
    if not m:
        return False
    a = re.escape(m.group(1))
    post = guards(pre[0] + m.end(), a)
    if post is None:
        return False
    pos, empty_guard = post
    st = re.match(r"\s*checkpointPath\s*=\s*" + a + r"\s*;\s*(?:break\s*;)?", text[pos:])
    if not (empty_guard and st):
        return False
    rest = text[pos + st.end():]
    # without braces the region runs on into the next case: it must start there
    if not rest.strip():
        return True
    return not base and re.match(r"\s*(?:case\b|default\s*:)", rest) is not None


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
    if alias_guarded(case_san):
        sys.exit(0)
sys.exit(1)
