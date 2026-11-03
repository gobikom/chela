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

Helper shape (chela#766): a trigger inside a bash function is judged at every
place the function is called (up to 3 levels), so `if [ "$S" = "401" ]; then
if reset_smoke_account; then ... retry` passes like the inline form, and a
helper that is never called, or called outside the 401 gate, does not. Only a
call in command position counts: `echo reset_smoke_account`, `X=reset_smoke_account`
and `declare -f reset_smoke_account` mention the helper without running it, and a
`gh workflow run` inside a comment or string is not a trigger.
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


RESET_SAN = r"gh\s+workflow\s+run\s+(?:reset-smoke-account(?=[^\w-]|$)|\"[^\"]*\"|\$\{?\w+\}?)"
RESET_ORIG = r"gh\s+workflow\s+run\s+(?:reset-smoke-account|\"?\$\{?\w+\}?\"?)"
CURL = r"\bcurl\b"
LOGIN_EP = r"api/auth/login"


def _find_login_helpers(orig, san):
    """Find ALL bash functions whose body contains curl + api/auth/login.
    Returns dict: {func_name: (body_san, body_orig)} for each match."""
    helpers = {}
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(\s*\)\s*\{", san):
        fname = m.group(1)
        bo = m.end() - 1
        bc = balanced_span(san, bo, "{", "}")
        if bc == -1:
            continue
        body_san, body_orig = san[bo + 1:bc], orig[bo + 1:bc]
        if re.search(CURL, body_san) and re.search(LOGIN_EP, body_orig):
            helpers[fname] = (body_san, body_orig)
    return helpers


def helper_is_login(orig, san):
    """True if ANY function is defined as a real login helper."""
    return bool(_find_login_helpers(orig, san))


def login_subst_vars(orig, san):
    """Vars assigned from a REAL login command: `X=$(curl …api/auth/login…)`
    (curl on sanitized + endpoint on original), `X=$(helper)` where helper
    is a defined login function, or vars assigned inside a login helper
    via side-effect (bare call sets var in caller scope)."""
    vs = set()
    helpers = _find_login_helpers(orig, san)
    helper_names = set(helpers.keys())
    helper_re = "|".join(re.escape(n) for n in helper_names) if helper_names else None
    for m in re.finditer(r"([A-Za-z_]\w*)\s*=\$\(", san):
        po = m.end() - 1
        pc = balanced_span(san, po, "(", ")")
        if pc == -1:
            continue
        inner_san, inner_orig = san[po + 1:pc], orig[po + 1:pc]
        if re.search(CURL, inner_san) and re.search(LOGIN_EP, inner_orig):
            vs.add(m.group(1))
        elif helper_re and re.search(r"\b(?:" + helper_re + r")\b", inner_san):
            vs.add(m.group(1))
    for hname, (body_san, body_orig) in helpers.items():
        if re.search(r"^\s*" + re.escape(hname) + r"\s*$", san, re.MULTILINE):
            for vm in re.finditer(r"([A-Za-z_]\w*)\s*=\$\(", body_san):
                vpo = vm.end() - 1
                vpc = balanced_span(body_san, vpo, "(", ")")
                if vpc == -1:
                    continue
                inner_s = body_san[vpo + 1:vpc]
                inner_o = body_orig[vpo + 1:vpc]
                if re.search(CURL, inner_s) and re.search(LOGIN_EP, inner_o):
                    vs.add(vm.group(1))
    return vs


def has_real_login(orig, san, lo, hi):
    """A real login command in orig/san[lo:hi]: a visible curl AND the endpoint
    in the region, or a defined-login-helper invocation."""
    if re.search(CURL, san[lo:hi]) and re.search(LOGIN_EP, orig[lo:hi]):
        return True
    helpers = _find_login_helpers(orig, san)
    for hname in helpers:
        if re.search(r"\b" + re.escape(hname) + r"\b", san[lo:hi]):
            return True
    return False


def bash_functions(san):
    """[(name, def_start, body_start, body_end)] for `name() {…}` and
    `function name [()] {…}` definitions (sanitized text)."""
    out = []
    for m in re.finditer(r"(?:\bfunction\s+([A-Za-z_]\w*)\s*(?:\(\s*\))?|\b([A-Za-z_]\w*)\s*\(\s*\))\s*\{", san):
        bo = m.end() - 1
        bc = balanced_span(san, bo, "{", "}")
        if bc != -1:
            out.append((m.group(1) or m.group(2), m.start(), bo + 1, bc))
    return out


def effective_positions(san, pos, depth=0):
    """Where a command at `pos` actually runs. Outside any function: `pos`
    itself. Inside function F: every live call site of F (outside F's own
    definition), resolved again — so a trigger moved into a
    `reset_smoke_account()` helper is judged where the helper is called.
    A helper that is never called yields no position."""
    fns = bash_functions(san)
    inside = [f for f in fns if f[2] <= pos < f[3]]
    if not inside:
        return [pos]
    if depth >= 3:
        return []
    name, d0, _, d1 = max(inside, key=lambda f: f[2])  # innermost
    out = []
    for c in re.finditer(r"(?<![\w-])" + re.escape(name) + r"(?![\w-])", san):
        if d0 <= c.start() < d1 + 1 or not is_command(san, c.start(), c.end()):
            continue
        out.extend(effective_positions(san, c.start(), depth + 1))
    return out


# words after which the next word is a command (not an argument)
CMD_LEAD = re.compile(r"(?:^|[;&|({`!]|\$\(|(?:^|\s)(?:then|do|else|elif|if|while|until|time))\s*$")


def is_command(san, start, end):
    """True if the word at san[start:end] runs as a command: first word of a
    simple command (line start, or after ; && || | ( { ` $( ! then do else
    elif if while until), not an argument (`echo name`, `declare -f name`),
    not an assignment value (`X=name`) and not a definition (`name()`)."""
    line0 = san.rfind("\n", 0, start) + 1
    if not CMD_LEAD.search(san[line0:start]):
        return False
    return not re.match(r"\s*(?:=|\(\s*\))", san[end:])


def gated_with_retry(orig_r, san_r, p_reset):
    """The original rule at one position: inside an if-block whose condition
    tests a REAL login-status var against 401, and a real login after it."""
    gate = None
    for if_start, then_start, fi_start in if_offsets(san_r):
        if then_start + 4 < p_reset < fi_start:
            cond = re.sub(r"#.*", "", orig_r[if_start:then_start])
            if re.search(r"\b401\b", cond):
                gate = (if_start, cond)
                break
    if gate is None:
        return False
    gate_if_start, cond = gate
    login_vars = login_subst_vars(orig_r[:gate_if_start], san_r[:gate_if_start])
    if not any(re.search(r"\$\{?" + re.escape(lv) + r"\}?", cond) for lv in login_vars):
        return False
    return has_real_login(orig_r, san_r, p_reset, len(san_r))


doc = yaml.safe_load(open(ACTION))
steps = (doc.get("runs") or {}).get("steps") or []

ok = False
for step in steps:
    r = step.get("run")
    if not r:
        continue
    orig_r, san_r = str(r), bash_sanitize(str(r))
    # helper-shape (chela#766 c3f1): judge every trigger at the place it runs
    # RESET_ORIG hits count only where the sanitized text is live code too
    # (not inside a comment or string): `# gh workflow run …` is not a trigger
    hits = list(re.finditer(RESET_SAN, san_r))
    hits += [m for m in re.finditer(RESET_ORIG, orig_r) if san_r[m.start():m.start() + 2] == "gh"]
    for rt in hits:
        if is_command(san_r, rt.start(), rt.start() + 2) and any(gated_with_retry(orig_r, san_r, p) for p in effective_positions(san_r, rt.start())):
            ok = True
            break
    if ok:
        break
    rt = re.search(RESET_SAN, san_r) or re.search(RESET_ORIG, orig_r)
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
