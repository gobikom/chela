#!/usr/bin/env python3
"""F1: on a smoke-login 401, the deploy workflow must auto-reset the smoke
account and retry the login (self-healing for credential drift). Issue
sample-app#2107, fix sample-app#2112 (merge 829204bb). Pre-fix: the smoke
login was single-shot — a stale smoke account failed the deploy with no recovery.

The observable property (in the smoke-test-api composite action's login run
block): a `gh workflow run reset-smoke-account` trigger that is GATED ON A 401
CONDITION REFERENCING THE REAL LOGIN-STATUS VARIABLE, followed by a REAL second
login attempt.

verify_script has full python3 stdlib + pyyaml; the action is parsed
structurally (yaml.safe_load) to get the per-step run scripts, then each run
script is analyzed as bash.

A REAL LOGIN COMMAND = a command substitution `$(…)` containing a visible
`curl` AND the `api/auth/login` endpoint (curl on SANITIZED text so an
echo/string/comment can't fake it; the endpoint is double-quoted so it is read
on the ORIGINAL text at the same offsets), OR a `$(attempt_login)` invocation
of a helper that is itself defined as a real login (curl + endpoint).

Anti-gaming (EVAL-STANDARDS §2, batch-1 + R2/R3 classes):
- gate references the real login-status var (R2): the 401-condition must
  reference a var bound by a REAL login command — not just the token 401, and
  not a var bound by `$(echo api/auth/login)` (R3: echo/strings never count).
- retry is a real login (R2/R3): after the trigger, a fresh curl to
  api/auth/login or a helper re-invocation — a bare `LOGIN_STATUS=200` or an
  echoed `api/auth/login` string does not count.
- substring vs boundary: `reset-smoke-account` matched with a trailing
  non-word/non-hyphen boundary.
- comment / string-literal: bash_sanitize strips # comments and blanks string
  interiors for the structural signals.
"""
import re
import sys
import yaml

ACTION = ".github/actions/smoke-test-api/action.yml"


def bash_sanitize(src):
    """Length-preserving: blank '...' / "..." interiors and strip # comments."""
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


def balanced_span(text, open_idx, open_ch, close_ch):
    depth = 0
    for j in range(open_idx, len(text)):
        if text[j] == open_ch:
            depth += 1
        elif text[j] == close_ch:
            depth -= 1
            if depth == 0:
                return j
    return -1


def if_offsets(san):
    """Offsets (if_start, then_start, fi_start) for `if … then … fi` blocks,
    read off sanitized text (length-preserving -> same offsets on original)."""
    out, stack = [], []
    for m in re.finditer(r"\b(if|then|fi)\b", san):
        kw = m.group(1)
        if kw == "if":
            stack.append([m.start(), None])
        elif kw == "then" and stack and stack[-1][1] is None:
            stack[-1][1] = m.start()
        elif kw == "fi" and stack:
            if_start, then_start = stack.pop()
            if then_start is not None:
                out.append((if_start, then_start, m.start()))
    return out


RESET = r"gh\s+workflow\s+run\s+reset-smoke-account(?=[^\w-]|$)"
CURL = r"\bcurl\b"
LOGIN_EP = r"api/auth/login"


def helper_is_login(orig, san):
    """True if `attempt_login() { … }` is defined as a real login helper
    (body has a visible curl + the api/auth/login endpoint)."""
    for m in re.finditer(r"\battempt_login\s*\(\s*\)\s*\{", san):
        bo = m.end() - 1
        bc = balanced_span(san, bo, "{", "}")
        if bc != -1 and re.search(CURL, san[bo + 1:bc]) and re.search(LOGIN_EP, orig[bo + 1:bc]):
            return True
    return False


def _helper_side_effect_vars(orig, san):
    """Vars assigned inside a login helper via side-effect (not subshell).

    Pattern: `attempt_login() { ... VAR=$(curl ...api/auth/login...) ... }`
    followed by a bare `attempt_login` call. The VAR is set in the caller's
    scope (bash functions share scope unless explicitly localed)."""
    vs = set()
    for m in re.finditer(r"\battempt_login\s*\(\s*\)\s*\{", san):
        bo = m.end() - 1
        bc = balanced_span(san, bo, "{", "}")
        if bc == -1:
            continue
        body_san, body_orig = san[bo + 1:bc], orig[bo + 1:bc]
        if not (re.search(CURL, body_san) and re.search(LOGIN_EP, body_orig)):
            continue
        for vm in re.finditer(r"([A-Za-z_]\w*)\s*=\$\(", body_san):
            vpo = vm.end() - 1
            vpc = balanced_span(body_san, vpo, "(", ")")
            if vpc == -1:
                continue
            inner_san = body_san[vpo + 1:vpc]
            inner_orig = body_orig[vpo + 1:vpc]
            if re.search(CURL, inner_san) and re.search(LOGIN_EP, inner_orig):
                vs.add(vm.group(1))
    return vs


def login_subst_vars(orig, san):
    """Vars assigned from a REAL login command: `X=$(curl …api/auth/login…)`
    (curl on sanitized + endpoint on original, same substitution),
    `X=$(attempt_login)` where attempt_login is a defined login helper, or
    vars assigned inside a login helper via side-effect (bare call)."""
    vs = set()
    helper = helper_is_login(orig, san)
    for m in re.finditer(r"([A-Za-z_]\w*)\s*=\$\(", san):
        po = m.end() - 1
        pc = balanced_span(san, po, "(", ")")
        if pc == -1:
            continue
        inner_san, inner_orig = san[po + 1:pc], orig[po + 1:pc]
        if re.search(CURL, inner_san) and re.search(LOGIN_EP, inner_orig):
            vs.add(m.group(1))
        elif helper and re.search(r"\battempt_login\b", inner_san):
            vs.add(m.group(1))
    if helper and re.search(r"^\s*attempt_login\s*$", san, re.MULTILINE):
        vs |= _helper_side_effect_vars(orig, san)
    return vs


def has_real_login(orig, san, lo, hi):
    """A real login command in orig/ran[lo:hi]: a visible curl AND the endpoint
    in the region, or a defined-login-helper invocation."""
    if re.search(CURL, san[lo:hi]) and re.search(LOGIN_EP, orig[lo:hi]):
        return True
    if helper_is_login(orig, san) and re.search(r"\battempt_login\b", san[lo:hi]):
        return True
    return False


doc = yaml.safe_load(open(ACTION))
steps = (doc.get("runs") or {}).get("steps") or []

ok = False
for step in steps:
    r = step.get("run")
    if not r:
        continue
    orig_r, san_r = str(r), bash_sanitize(str(r))
    rt = re.search(RESET, san_r)
    if not rt:
        continue
    p_reset = rt.start()
    # find the gate = an if-block containing the trigger whose condition has 401
    gate = None
    for if_start, then_start, fi_start in if_offsets(san_r):
        if then_start + 4 < p_reset < fi_start:
            cond = re.sub(r"#.*", "", orig_r[if_start:then_start])
            if re.search(r"\b401\b", cond):
                gate = (if_start, cond)
                break
    if gate is None:
        continue
    gate_if_start, cond = gate
    # login-status vars bound to a REAL login BEFORE the gate (in scope at the
    # condition) — so a var bound by `$(echo api/auth/login)` upstream does not
    # count, even if a later retry rebinds it.
    login_vars = login_subst_vars(orig_r[:gate_if_start], san_r[:gate_if_start])
    if not any(re.search(r"\$\{?" + re.escape(lv) + r"\}?", cond) for lv in login_vars):
        continue
    # RETRY: a real second login attempt after the trigger.
    if has_real_login(orig_r, san_r, p_reset, len(san_r)):
        ok = True
        break

sys.exit(0 if ok else 1)
