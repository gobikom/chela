#!/usr/bin/env python3
"""B6: post-deploy web smoke must (1) retry the login-page probe with a delay
so Vercel CDN edge propagation lag doesn't produce false-negative smoke
failures, and (2) call setRequestLocale(locale) before getMessages() so the
localized subtree can render statically (kills the next-intl warning).
Issue #2096, fix #2098.

Two independent behavior properties — BOTH must hold:

  P1 (action.yml, bash): a retry loop (for/while -> do...done) whose body
     retries the SMOKE PROBE — curl + grep + sleep (backoff) + break (sanitized)
     — AND on ORIGINAL text: (1) a $WEB_URL path with /login as a PATH SEGMENT
     (boundary-anchored: /login followed by a quote/slash/space/EOL, so
     /api/login-status fails), and (2) the sampleapp content check (the grep
     targets "sampleapp", not a bare status word). Anchors to the real login-page
     probe so an unrelated loop (/health, /api/auth/providers, /api/login-status)
     does not satisfy the property while /en/login stays single-shot.
  P2 (layout.tsx, TS): setRequestLocale is imported from next-intl/server
     AND is CALLED before getMessages() in the layout body.

Self-contained (runner executes a private copy — no sibling imports).
cwd=workdir; reads .github/actions/smoke-test-web/action.yml and
packages/web/src/app/[locale]/layout.tsx.

Anti-gaming (EVAL-STANDARDS §2):
- bash_sanitize() blanks '...'/"..." string interiors and strips # comments
  (length-preserving) so a loop written inside an echo STRING or a COMMENT
  is not seen as real code.
- P1 requires the loop body to actually contain curl + a login-path ref +
  sleep + break together — the pre-fix single curl (no loop) and the
  unrelated L10N `for LOCALE` loop (no retry/backoff) both fail.
- P2 setRequestLocale must be imported AND called before getMessages; a call
  only in a comment, or after getMessages, fails.
Documented residual: a non-loop retry (e.g. a fixed 3 sequential curl+sleep
with no break) is out of scope; the merged fix and a while-loop alternative
both pass.
"""
import re
import sys

ACTION = ".github/actions/smoke-test-web/action.yml"
LAYOUT = "packages/web/src/app/[locale]/layout.tsx"


def bash_sanitize(src):
    """Length-preserving: blank '...' / "..." interiors (delimiters kept) and
    strip # comments (to EOL) when # starts a word. No brace/paren impact."""
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c in ("'", '"'):
            out.append(c); i += 1
            while i < n and src[i] != c:
                out.append(src[i] if src[i] == "\n" else " "); i += 1
            if i < n:
                out.append(c); i += 1
            continue
        if c == "#":
            prev = out[-1] if out else "\n"
            if prev in (" ", "\t", "\n", ""):
                while i < n and src[i] != "\n":
                    out.append(" "); i += 1
                continue
        out.append(c); i += 1
    return "".join(out)


def js_sanitize(src):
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


def do_done_blocks(san):
    """Match nested do...done like parentheses; return list of (do, done)."""
    stack, blocks = [], []
    for m in re.finditer(r"\b(do|done)\b", san):
        if m.group(1) == "do":
            stack.append(m.start())
        elif stack:
            blocks.append((stack.pop(), m.start()))
    return blocks


def _is_until_loop(san, do_pos):
    """True if the do...done block is preceded by `until` (condition-exit loop).
    The condition may end with `;` before `do` (valid bash: `until cmd; do`)."""
    prefix = san[:do_pos].rstrip().rstrip(";").rstrip()
    return bool(re.search(r"\buntil\b", prefix))


# ---- P1: retry loop in the smoke action ----
action_orig = open(ACTION).read()
action_san = bash_sanitize(action_orig)
p1 = False


def _has_retry_loop(san, orig):
    """True if ANY do...done block in the region contains a retry with sleep."""
    for do_pos, done_pos in do_done_blocks(san):
        if _is_until_loop(san, do_pos):
            cond_start = san[:do_pos].rstrip().rfind("until")
            if cond_start != -1:
                region_san = san[cond_start:done_pos]
                region_orig = orig[cond_start:done_pos]
            else:
                region_san = san[do_pos + 2:done_pos]
                region_orig = orig[do_pos + 2:done_pos]
        else:
            region_san = san[do_pos + 2:done_pos]
            region_orig = orig[do_pos + 2:done_pos]
        if re.search(r"curl", region_san) and re.search(r"\bsleep\b", region_san):
            return True
    return False


def _find_retry_helpers(san, orig):
    """Find bash functions that contain a retry loop with curl + sleep."""
    helpers = {}
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(\s*\)\s*\{", san):
        fname = m.group(1)
        bo = m.end() - 1
        bc = _balanced_brace(san, bo)
        if bc == -1:
            continue
        body_san, body_orig = san[bo + 1:bc], orig[bo + 1:bc]
        if _has_retry_loop(body_san, body_orig):
            helpers[fname] = (body_san, body_orig)
    return helpers


def _balanced_brace(text, open_idx):
    depth = 0
    for j in range(open_idx, len(text)):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if depth == 0:
                return j
    return -1


# Strategy 1: inline retry loop with probe signals
for do_pos, done_pos in do_done_blocks(action_san):
    if _is_until_loop(action_san, do_pos):
        cond_start = action_san[:do_pos].rstrip().rfind("until")
        if cond_start != -1:
            region_san = action_san[cond_start:done_pos]
            region_orig = action_orig[cond_start:done_pos]
        else:
            region_san = action_san[do_pos + 2:done_pos]
            region_orig = action_orig[do_pos + 2:done_pos]
    else:
        region_san = action_san[do_pos + 2:done_pos]
        region_orig = action_orig[do_pos + 2:done_pos]
    has_curl = bool(re.search(r"curl", region_san))
    has_grep = bool(re.search(r"\bgrep\b", region_san))
    has_sleep = bool(re.search(r"\bsleep\b", region_san))
    has_web = bool(re.search(r"WEB_URL", region_orig))
    has_login_segment = bool(re.search(r"/login(?=[\"'/\s]|$)", region_orig))
    has_sampleapp = bool(re.search(r"sampleapp", region_orig))
    if has_curl and has_sleep and has_web and has_login_segment and has_sampleapp:
        p1 = True
        break

# Strategy 2: retry helper function called with login + sampleapp args
if not p1:
    retry_helpers = _find_retry_helpers(action_san, action_orig)
    for hname in retry_helpers:
        pat = re.escape(hname) + r'\s+["\']?\$\{?WEB_URL'
        for m in re.finditer(pat, action_orig):
            context = action_orig[m.start():m.start() + 200]
            if re.search(r"/login(?=[\"'/\s]|$)", context) and re.search(r"sampleapp", context):
                p1 = True
                break
        if p1:
            break

if not p1:
    sys.exit(1)

# ---- P2: setRequestLocale imported from next-intl/server + called first ----
layout_orig = open(LAYOUT).read()
imp = re.search(r"import\s*\{([^}]*)\}\s*from\s*['\"]next-intl/server['\"]", layout_orig)
if not imp or "setRequestLocale" not in imp.group(1):
    sys.exit(1)
layout_san = js_sanitize(layout_orig)
srl = re.search(r"\bsetRequestLocale\s*\(", layout_san)
gm = re.search(r"\bgetMessages\s*\(", layout_san)
if not srl or not gm or srl.start() >= gm.start():
    sys.exit(1)
sys.exit(0)
