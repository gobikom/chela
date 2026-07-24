#!/usr/bin/env python3
"""B5: the countersign-DPA request mutation must show a SUCCESS toast on
submit. The #2069 bug: useRequestCountersignedDpa() had an onError handler
(showing toast.error) but NO onSuccess handler, so a successful submit gave
the user no feedback.

The observable property, per fix #2073: useRequestCountersignedDpa()'s
useMutation options include an onSuccess callback whose body calls
toast.success(...). (Whether the message is an i18n key or a literal string
is irrelevant to the behavior — both show a toast.)

Self-contained (runner executes a private copy — no sibling imports).
cwd=workdir; reads packages/web/src/hooks/queries/use-security-settings.ts.

Scope is CRITICAL: the file has SEVERAL other hooks (useSignDpa,
useSubProcessorPref) that already have onSuccess callbacks (which invalidate
queries, not toasts). The check must locate the useRequestCountersignedDpa
hook specifically — a naive "onSuccess exists anywhere" check false-passes
the pre-fix file.

Anti-gaming (EVAL-STANDARDS §2):
- sanitize() length-preserving; onSuccess written in a COMMENT vanishes.
- toast.success must be inside the onSuccess callback's OWN brace block (not
  the sibling onError's, which already calls toast.error pre-fix).
- toast shadowing: the imported Sonner `toast` must remain unshadowed — reject
  a local const/let/var toast declaration, OR a callback param named `toast`
  (onSuccess: (toast) => {...} shadows the import).
- a toast.success surviving only inside an `if (false)` dead branch is
  rejected (has_live).
"""
import re
import sys

PATH = "packages/web/src/hooks/queries/use-security-settings.ts"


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


def has_live(text, pattern, abs_base, san):
    for m in re.finditer(pattern, text):
        if not in_dead_if(san, abs_base + m.start()):
            return True
    return False


def callback_block(text, colon_end):
    """(brace_idx, close_idx) of the callback body following `onSuccess:`,
    else None. Handles `() => {..}`, `async () => {..}`, `(x) => {..}`,
    `function(..) {..}`, and method shorthand `onSuccess(..) {..}`."""
    after = text[colon_end:]
    am = re.search(r"=>", after)
    if am:
        rel = after.find("{", am.end())
    else:
        # method shorthand: onSuccess() { .. }  -> the '(' then '{'
        rel = after.find("{")
    if rel == -1:
        return None
    abs_brace = colon_end + rel
    bc = balanced_span(text, abs_brace)
    return (abs_brace, bc) if bc != -1 else None


orig = open(PATH).read()
san = sanitize(orig)
assert len(san) == len(orig)

span = func_body(san, "useRequestCountersignedDpa")
if not span:
    sys.exit(1)
bs, be = span
body = san[bs:be]

# toast shadowing (closes the codex spoof): the imported Sonner `toast` binding
# must remain unshadowed. A local `const/let/var toast = { success: ()=>{} }`
# makes `toast.success(...)` a no-op call on the shadow, not a real toast.
if re.search(r"\b(?:const|let|var)\s+toast\b", body):
    sys.exit(1)

om = re.search(r"\bonSuccess\b\s*:", body)
if not om:
    sys.exit(1)
cb = callback_block(body, om.end())
if not cb:
    sys.exit(1)
abs_brace, bc = cb
# param shadowing (R3): a callback/arrow param named `toast` also shadows the
# imported Sonner binding — e.g. onSuccess: (toast) => { toast.success(...) }.
# The param list sits in the callback signature (between `onSuccess:` and the
# body brace); reject if it binds `toast` at any position.
sig = body[om.end():abs_brace]
if re.search(r"\(\s*[^)]*\btoast\b[^)]*\)", sig):
    sys.exit(1)
callback = body[abs_brace + 1:bc]
# absolute base (within `body`) for dead-if bookkeeping
if has_live(callback, r"\btoast\.success\s*\(", abs_brace + 1, body):
    sys.exit(0)
sys.exit(1)
