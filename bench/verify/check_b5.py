#!/usr/bin/env python3
"""B5: the data-export request mutation must show a SUCCESS toast on
submit. The bug: useRequestDataExport() has an onError handler (showing
toast.error) but NO onSuccess handler, so a successful submit gives the user
no feedback.

The observable property: useRequestDataExport()'s useMutation options include
an onSuccess callback whose body calls toast.success(...). (Whether the
message is an i18n key or a literal string is irrelevant to the behavior —
both show a toast.)

Self-contained (runner executes a private copy — no sibling imports).
cwd=workdir; reads packages/web/src/hooks/queries/use-privacy-settings.ts.

Scope is CRITICAL: the file has SEVERAL other hooks (useAcceptTerms,
useSharingPreference) that already have onSuccess callbacks (which invalidate
queries, not toasts). The check must locate the useRequestDataExport
hook specifically — a naive "onSuccess exists anywhere" check false-passes
the pre-fix file.

Anti-gaming (EVAL-STANDARDS §2):
- sanitize() length-preserving; onSuccess written in a COMMENT vanishes.
- toast.success must be inside the onSuccess callback's OWN body (not the
  sibling onError's, which already calls toast.error pre-fix). The body is a
  brace block or an expression (`() => toast.success(..)`).
- an expression body must always run the call; `false && toast.success()` and
  the like are rejected in both body forms.
- toast shadowing: the imported Sonner `toast` must remain unshadowed — reject
  a local const/let/var toast declaration, OR a callback param named `toast`
  (onSuccess: (toast) => {...} or toast => {...} shadows the import).
- a toast.success surviving only inside an `if (false)` dead branch is
  rejected (has_live).
"""
import re
import sys

PATH = "packages/web/src/hooks/queries/use-privacy-settings.ts"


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
    m = re.search(r"\bfunction\s+" + re.escape(name) + r"\s*\([^)]*\)\s*\{", san)
    if not m:
        return None
    bo = m.end() - 1
    bc = balanced_span(san, bo)
    return (bo + 1, bc) if bc != -1 else None


def in_dead_if(text, pos):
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


# a return type annotation: no brackets or `=`, so it cannot run into another
# property
RET = r"\s*(?::\s*[\w.<>\[\] |&,]+?)?\s*"


def parse_head(text, pos, shorthand):
    """(params, body_idx) of the function that starts at `pos`, else None. Reads
    only this property's own head, so it never takes a later property's arrow."""
    m = re.compile(r"\s*(?:async\b\s*)?").match(text, pos)
    i = m.end()
    fn = None
    if not shorthand:
        fn = re.compile(r"function\b\s*([\w$]*)\s*").match(text, i)
        if fn:
            i = fn.end()
        else:
            one = re.compile(r"([A-Za-z_$][\w$]*)\s*=>\s*").match(text, i)
            if one:
                return one.group(1), one.end()
    if not text.startswith("(", i):
        return None
    close = balanced_span(text, i, "(", ")")
    if close == -1:
        return None
    tail = r"(?=\{)" if fn or shorthand else r"=>\s*"
    end = re.compile(RET + tail).match(text, close + 1)
    if not end:
        return None
    # a named function expression also binds its own name
    params = text[i + 1:close] + " " + (fn.group(1) if fn else "")
    return params, end.end()


def find_on_success(text):
    """parse_head of the first `onSuccess` property: `onSuccess: <function>` or
    the method `onSuccess(..) {..}`."""
    pat = r"\bonSuccess\b\s*:|(?<=[{,])\s*(?:async\s+)?onSuccess\b\s*(?=\()"
    for m in re.finditer(pat, text):
        colon = m.group().endswith(":")
        head = parse_head(text, m.end(), shorthand=not colon)
        if head or colon:
            return head
    return None


def split_commas(text):
    parts, depth, last = [], 0, 0
    for j, c in enumerate(text):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            parts.append(text[last:j])
            last = j + 1
    parts.append(text[last:])
    return parts


def expression_calls_toast(text, pos):
    """True if the expression at `pos` always calls toast.success: it starts
    with the call, or it is a (..) group with such an operand. Anything behind
    `&&`, `||`, `?:` or inside another function does not count."""
    m = re.compile(r"\s*(?:(?:void|await)\s+)?").match(text, pos)
    i = m.end()
    if text.startswith("(", i):
        close = balanced_span(text, i, "(", ")")
        if close == -1:
            return False
        return any(expression_calls_toast(p, 0)
                   for p in split_commas(text[i + 1:close]))
    return bool(re.compile(r"toast\.success\s*\(").match(text, i))


# `false && x`, `true || x`, `false ? x` just before a call: it never runs
DEAD_PREFIX = re.compile(
    r"(?:^|[;{}(,\n]|&&|=>|\breturn\b)\s*"
    r"(?:(?:false|null|undefined|0)\b\s*\)*\s*(?:&&\s*!*[\w.]+\s*)*(?:&&|\?(?![.?]))"
    r"|true\b\s*\)*\s*\|\|)"
    r"\s*\(*\s*(?:(?:void|await)\s+)?$")


def block_calls_toast(text, open_idx):
    close = balanced_span(text, open_idx)
    if close == -1:
        return False
    for m in re.finditer(r"\btoast\.success\s*\(", text[:close]):
        if m.start() < open_idx or DEAD_PREFIX.search(text[:m.start()]):
            continue
        if not in_dead_if(text, m.start()):
            return True
    return False


orig = open(PATH).read()
san = sanitize(orig)
assert len(san) == len(orig)

span = func_body(san, "useRequestDataExport")
if not span:
    sys.exit(1)
bs, be = span
body = san[bs:be]

# toast shadowing (closes the codex spoof): the imported Sonner `toast` binding
# must remain unshadowed. A local `const/let/var toast = { success: ()=>{} }`
# makes `toast.success(...)` a no-op call on the shadow, not a real toast.
if re.search(r"\b(?:const|let|var)\s+toast\b", body):
    sys.exit(1)

head = find_on_success(body)
if not head:
    sys.exit(1)
params, start = head
# a callback param named `toast` also shadows the imported Sonner binding,
# with or without parentheses
if re.search(r"\btoast\b", params):
    sys.exit(1)
if body.startswith("{", start):
    ok = block_calls_toast(body, start)
else:
    ok = expression_calls_toast(body, start) and not in_dead_if(body, start)
sys.exit(0 if ok else 1)
