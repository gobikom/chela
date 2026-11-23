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

Provable shapes only (PR #1028 round 2): the gate is exactly
`if [ "$VAR" = "401" ]; then` (or `==` / `-eq`, `[[ ]]`), nothing else before
`then`, and VAR's last assignment before it is a real login. EVERY call of the
helper — found on the original text so `"reset_smoke_account"` counts, and in
every `;` / `&&` / `||` segment — must sit directly in the gate's then-branch
(an enclosing if may only hold it in its condition, or be a token/gh
precondition check). Every dispatch is a plain statement (or follows only
`[ -z|-n ]` tests in an if-condition), with only GH_*/GITHUB_* assignments or
`env GH_*=...` / `command` in front (`env PATH=... gh` rejects), and no
`return`/`exit` before it in its function can skip it or report success.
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


def effective_positions(san, pos, depth=0, orig=None):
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
    # a call written `"name"` / `'name'` runs the function too (PR #1028 round 2):
    # read call words on the original text, live (unquoted) or wholly quoted
    src = orig if orig is not None else san
    for c in re.finditer(r"(?<![\w-])([\"']?)" + re.escape(name) + r"\1(?![\w-])", src):
        word = src[c.start():c.end()]
        live = san[c.start():c.end()] == word or (c.group(1) and san[c.start()] == c.group(1)
                                                  and san[c.end() - 1] == c.group(1))
        if d0 <= c.start() < d1 + 1 or not live or not is_command(san, c.start(), c.end(), loose=True):
            continue
        out.extend(effective_positions(san, c.start(), depth + 1, orig))
    return out


# words after which the next word is a command (not an argument)
CMD_LEAD = re.compile(r"(?:^|[;&|({`!]|\$\(|(?:^|\s)(?:then|do|else|elif|if|while|until|time))\s*$")


def is_command(san, start, end, loose=False):
    """True if the word at san[start:end] runs as a command: first word of a
    simple command (line start, or after ; && || | ( { ` $( ! then do else
    elif if while until), not an argument (`echo name`, `declare -f name`),
    not an assignment value (`X=name`) and not a definition (`name()`).
    Leading `NAME=value` assignments are skipped (#803). For the `gh` binary
    only, ONE wrapper is also allowed: `env [NAME=value...] gh` or `command gh`
    (PR #1028 round 1): `env command gh` runs no gh, and `command helper`
    bypasses a shell function, so neither counts; `command -v gh` is a probe."""
    line0 = san.rfind("\n", 0, start) + 1
    lead = san[line0:start]
    if not loose and re.search(r"(?:^|[;&|({!\s])(?:false|!\s*true)\s*&&|(?:^|[;&|({!\s])(?:true|:)\s*\|\|", lead):
        return False  # short-circuited by a constant: `false && gh ...` never runs
    ASSIGN = r"[A-Za-z_]\w*=(?:\"[^\"]*\"|'[^']*'|[^\s;&|()]*)\s+$"
    stripped = False
    while True:
        m = re.search(r"(?:(?<=[\s;&|({`!])|^)" + ASSIGN, lead)
        if not m:
            break
        lead, stripped = lead[:m.start()], True
    if san[start:end] == "gh":
        m = re.search(r"(?:(?<=[\s;&|({`!])|^)env\s+$", lead)
        if m:
            lead = lead[:m.start()]
            while True:  # assignments before `env` are fine too
                m = re.search(r"(?:(?<=[\s;&|({`!])|^)" + ASSIGN, lead)
                if not m:
                    break
                lead = lead[:m.start()]
        elif not stripped:
            m = re.search(r"(?:(?<=[\s;&|({`!])|^)command\s+$", lead)
            if m:
                lead = lead[:m.start()]
    if not CMD_LEAD.search(lead):
        return False
    return not re.match(r"\s*(?:=|\(\s*\))", san[end:])


def heredoc_spans(orig):
    """(start, end) of every heredoc body: text there is data, not commands."""
    out = []
    for m in re.finditer(r"<<-?\s*(['\"]?)([A-Za-z_]\w*)\1", orig):
        b0 = orig.find("\n", m.end())
        if b0 == -1:
            continue
        e = re.compile(r"^\s*" + m.group(2) + r"\s*$", re.M).search(orig, b0 + 1)
        out.append((b0, e.start() if e else len(orig)))
    return out


def is_401_gate(cond, login_vars):
    """cond is EXACTLY `[ "$VAR" = "401" ]` (or `==` / `-eq`, `[[ ... ]]`,
    either operand order) for a real login-status VAR, then `;`/newline and
    nothing else before `then` (PR #1028 round 2: `[ ... ]; true; then`,
    `printf ... [ ... ]` and any other wrapper do not control the branch).
    Returns the VAR, else None."""
    for lv in login_vars:
        v = r"(?:\"\$\{?" + re.escape(lv) + r"\}?\"|\$\{?" + re.escape(lv) + r"\}?)"
        n = r"(?:\"401\"|'401'|401)"
        op = r"\s+(?:==?|-eq)\s+"
        for body in (v + op + n, n + op + v):
            if re.fullmatch(r"\s*(?:\[\s+" + body + r"\s+\]|\[\[\s+" + body + r"\s+\]\])\s*;?\s*", cond):
                return lv
    return None


def last_assignment_is_login(orig_r, san_r, var, if_start):
    """The last assignment to var before the gate is a real login command
    (`VAR=$(curl ...api/auth/login...)` or `VAR=$(login_helper)`): a
    `VAR=401` / `VAR=x` / `read VAR` in between forges the status."""
    last = None
    for m in re.finditer(r"(?<![\w$])(?:" + re.escape(var) + r"\+?=|(?:read|let|declare|typeset|local|export|readonly)\b"
                         r"[^\n;|&]*?(?<![\w$])" + re.escape(var) + r"(?![\w]))", san_r[:if_start]):
        last = m
    if last is None or not re.match(re.escape(var) + r"=\$\(", san_r[last.start():]):
        return False
    po = last.start() + len(var) + 2
    pc = balanced_span(san_r, po, "(", ")")
    if pc == -1:
        return False
    return has_real_login(orig_r, san_r, po, pc)


def precondition_only(cond):
    """An if-condition that only checks the reset's preconditions — token /
    repo set (`[ -z "$VAR" ]`, `[ -n "$VAR" ]`) or gh installed
    (`command -v gh >/dev/null 2>&1`), joined by `||` / `&&` / `!`. Such a
    branch is how a correct fix degrades when it cannot dispatch; a constant
    (`if false`) or any other test is not."""
    test = (r"\s*!?\s*(?:\[\s+-[zn]\s+\"\s*\"\s+\]"
            r"|command\s+-v\s+gh(?:\s*>\s*/dev/null)?(?:\s*2\s*>\s*&\s*1)?)\s*")
    parts = re.split(r"\|\||&&", cond.strip().rstrip(";"))
    return all(re.fullmatch(test, x) for x in parts)


def directly_in_branch(san_r, then_start, fi_start, p):
    """p is not nested inside anything between the gate's `then` and p that
    may skip it: every if-block opened in between and still open at p must
    have p in its CONDITION (`if cmd && helper; then`) or be a reset
    precondition check (precondition_only), and no loop / case
    is open at p (`if false; then helper; fi` never runs the helper)."""
    for a, t, f in if_offsets(san_r):
        if then_start < a < p < f and not (a < p < t) and not precondition_only(san_r[a + 2:t]):
            return False
    seg = san_r[then_start:p]
    opened = len(re.findall(r"\b(?:while|until|for|select)\b", seg)) - len(re.findall(r"\bdone\b", seg))
    cases = len(re.findall(r"\bcase\b", seg)) - len(re.findall(r"\besac\b", seg))
    return opened <= 0 and cases <= 0


def no_early_exit(san, lo, hi):
    """No `return`/`exit` in san[lo:hi] can skip what follows unconditionally
    or report success: each one is `return|exit <nonzero>` inside a closed
    if-block or an `|| { ...; }` / `&& { ...; }` group on its line."""
    closed = [(a, f) for a, _, f in if_offsets(san) if lo <= a and f < hi]
    for m in re.finditer(r"(?<![\w-])(?:return|exit)(?![\w-])", san[lo:hi]):
        q = lo + m.start()
        if not re.match(r"\s+[1-9]\d*\b", san[q + len(m.group(0)):]):
            return False
        line = san[san.rfind("\n", 0, q) + 1:q]
        if not (any(a < q < f for a, f in closed) or re.search(r"(?:\|\||&&)\s*\{[^{}]*$", line)):
            return False
    return True


def gh_trigger_clean(san, start):
    """The `gh` at start is a provable dispatch statement: at line start (or
    right after if/then/do/else, optionally negated), with only GH_*/GITHUB_*
    assignments, `env GH_*=...` or `command` in front — not inside a `&&`/`||`
    chain (except after `[ -z|-n "..." ]` precondition tests in an if/elif
    condition) and not under `env PATH=...` or another environment rewrite."""
    line0 = san.rfind("\n", 0, start) + 1
    lead = san[line0:start]
    TOK = r"(?:GH|GITHUB)_\w*=(?:\"[^\"]*\"|'[^']*'|[^\s;&|()]*)\s+"
    lead = re.sub(r"(?:(?:env\s+)?(?:" + TOK + r")*|command\s+)$", "", lead, count=1)
    lead = re.sub(r"(?:" + TOK + r")*$", "", lead, count=1)
    if re.fullmatch(r"\s*(?:(?:if|then|do|else|elif)\s+)?(?:!\s+)?", lead):
        return True
    # an if-condition fallback: `if [ -z "$x" ] || ! gh workflow run ...; then`
    pre = r"!?\s*\[\s+-[zn]\s+\"\s*\"\s+\]\s*(?:\|\||&&)\s*"
    return re.fullmatch(r"\s*(?:if|elif)\s+(?:" + pre + r")+(?:!\s+)?", lead) is not None


def in_then_branch(san_r, if_start, then_start, fi_start, p):
    """p is in the `then` branch of this if (not after its own else/elif)."""
    inner = [(a, f) for a, _, f in if_offsets(san_r) if if_start < a and f < fi_start]
    for m in re.finditer(r"\b(?:else|elif)\b", san_r[then_start:p]):
        q = then_start + m.start()
        if not any(a < q < f for a, f in inner):
            return False
    return True


def gated_with_retry(orig_r, san_r, p_reset):
    """The rule at one position: in the `then` branch of an if-block whose
    condition tests a REAL login-status var for equality with 401, and a real
    login after it."""
    for if_start, then_start, fi_start in if_offsets(san_r):
        if not (then_start + 4 < p_reset < fi_start):
            continue
        login_vars = login_subst_vars(orig_r[:if_start], san_r[:if_start])
        var = is_401_gate(orig_r[if_start + 2:then_start], login_vars)
        if (var and last_assignment_is_login(orig_r, san_r, var, if_start)
                and in_then_branch(san_r, if_start, then_start, fi_start, p_reset)
                and directly_in_branch(san_r, then_start, fi_start, p_reset)
                and no_early_exit(san_r, then_start + 4, p_reset)
                and has_real_login(orig_r, san_r, p_reset, len(san_r))):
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
    # helper-shape (chela#766 c3f1): judge every trigger at the place it runs
    # RESET_ORIG hits count only where the sanitized text is live code too
    # (not inside a comment or string): `# gh workflow run …` is not a trigger
    hits = list(re.finditer(RESET_SAN, san_r))
    hits += [m for m in re.finditer(RESET_ORIG, orig_r) if san_r[m.start():m.start() + 2] == "gh"]
    # EVERY place a dispatch actually runs (inline, or each call of the helper
    # it sits in) must be gated (PR #1028 round 1): one gated call does not
    # excuse an unconditional one. A `gh workflow run` that is not in command
    # position (echo / heredoc text, `command -v gh`) is not a dispatch. The
    # legacy single-trigger fallback was dropped: effective_positions already
    # covers the inline form, and the fallback skipped is_command.
    docs = heredoc_spans(orig_r)
    starts = sorted({m.start() for m in hits if not any(a < m.start() < b for a, b in docs)})
    live = [st for st in starts if is_command(san_r, st, st + 2, loose=True)]
    # every live dispatch must be a provable statement, and nothing before it
    # in its function may return early (PR #1028 round 2)
    if not all(gh_trigger_clean(san_r, st) for st in live):
        continue
    fns = bash_functions(san_r)
    if not all(no_early_exit(san_r, max(f[2] for f in fns if f[2] <= st < f[3]), st)
               for st in live if any(f[2] <= st < f[3] for f in fns)):
        continue
    positions = [p for st in live if is_command(san_r, st, st + 2)
                 for p in effective_positions(san_r, st, orig=orig_r)]
    if positions and all(gated_with_retry(orig_r, san_r, p) for p in positions):
        ok = True
        break

sys.exit(0 if ok else 1)
