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
    """True if the do...done block is preceded by `until` (condition-exit loop)."""
    prefix = san[:do_pos].rstrip()
    return bool(re.search(r"\buntil\b[^;]*$", prefix))


# ---- P1: retry loop in the smoke action ----
action_orig = open(ACTION).read()
action_san = bash_sanitize(action_orig)
p1 = False
for do_pos, done_pos in do_done_blocks(action_san):
    body_san = action_san[do_pos + 2:done_pos]
    body_orig = action_orig[do_pos + 2:done_pos]   # offsets identical (length-preserving)
    # The retry must be the SMOKE PROBE retried. curl + grep + sleep (backoff)
    # + break are checked on SANITIZED code (so a loop written inside an echo
    # STRING or a # comment is not seen as real code). The two probe anchors
    # are checked on ORIGINAL — the URL and the "sampleapp" marker both sit
    # inside double quotes, which bash_sanitize blanks:
    #   (1) a $WEB_URL path with /login as a PATH SEGMENT — boundary-anchored
    #       so /api/login-status (substring 'login', not a login page) fails.
    #   (2) the sampleapp content check — the grep must target "sampleapp", not a
    #       bare status word (ok). Closes the login-status spoof (R4).
    has_curl = bool(re.search(r"curl", body_san))
    has_grep = bool(re.search(r"\bgrep\b", body_san))
    has_sleep = bool(re.search(r"\bsleep\b", body_san))
    has_break = bool(re.search(r"\bbreak\b", body_san))
    has_backoff = has_sleep and (has_break or _is_until_loop(action_san, do_pos))
    has_web = bool(re.search(r"WEB_URL", body_orig))
    has_login_segment = bool(re.search(r"/login(?=[\"'/\s]|$)", body_orig))
    has_sampleapp = bool(re.search(r"sampleapp", body_orig))
    if has_curl and has_grep and has_backoff and has_web and has_login_segment and has_sampleapp:
        p1 = True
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
