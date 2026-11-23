#!/usr/bin/env python3
"""B3: the default re-embed checkpoint path must be env-scoped — a stale
checkpoint from one DATABASE_URL must not collide with another's. The #2131
property: two different DB URLs produce two different checkpoint path
filenames (env-scoping via a hash of the URL).

Self-contained (runner executes a private copy — no sibling imports).
cwd=workdir; reads packages/api/src/scripts/re-embed-all-vectors.ts.

Accepted fix classes (each requires a real crypto hash of a NON-constant
DB-URL reference whose digest is reflected in the checkpoint FILENAME):
  1. helper-function shape (merged fix #2144): a function hashing its dbUrl
     param, called as DEFAULT_CHECKPOINT_PATH = fn(<STRICT>) — the call
     argument must BE config.DATABASE_URL / process.env.DATABASE_URL
     DIRECTLY (not a local var). [closes the constant-env spoof: a local
     `const dbUrl = '<constant>'` passed to the helper never varies by env.]
  2. inline shape (alternative): a hash whose subject is config/process-env
     DATABASE_URL directly OR a local var whose assignment RHS traces to
     config/process-env DATABASE_URL in the sanitized scope.

  3. any other shape (chela#766, "Path E" below): follow the value instead
     of the shape. The env URL flows (through params, defaults, locals,
     call arguments, URL parsing) into createHash().update(), the digest
     flows into a "checkpoint" template, and that path reaches the live
     `checkpointPath` use site. Accepts e.g. hashing host:port/db parsed by
     `new URL(databaseUrl)` with credentials stripped.

STRICT = config.DATABASE_URL | process.env.DATABASE_URL (the env-backed refs).

Anti-gaming (EVAL-STANDARDS §2):
- sanitize() is LENGTH-PRESERVING (//, /* */, string/template interiors ->
  spaces, delimiters kept) so a hash whose .update() arg is a STRING LITERAL
  ('postgres://prod') has its arg blanked; real_subject() then finds the
  local var's assignment RHS blanked (no STRICT) -> RED. Constant hash =
  same path for every env = NOT env-scoped.
- the digest must land in the checkpoint FILENAME (a backtick template
  containing "checkpoint" interpolating the digest var, located on ORIGINAL
  text where interpolation survives). A digest only echoed to a log does not
  scope the path -> RED.
- guards containing the boolean literal `false` (dead branches) rejected.
- helper call arg must be STRICT directly — a local var (even one named
  dbUrl) at the call site is rejected.

Documented residual (EVAL-STANDARDS §2.4): a non-hash env discriminator
(e.g. a switch on a NODE_ENV literal) is out of scope for a lexer-grade
check; the "remove default, require --checkpoint-path" alternative (an
issue-listed option) is a different fix philosophy and also out of scope.
"""
import re
import sys

PATH = "packages/api/src/scripts/re-embed-all-vectors.ts"

# The env-backed DATABASE_URL references (the ONLY subjects that actually vary
# by environment). String-literal args are blanked by sanitize() and so never
# reach here — that is the constant-hash / constant-env defense.
STRICT = r"(?:config\.DATABASE_URL|process\.env\.DATABASE_URL)"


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


def func_def(san, name):
    """(param, body_start, body_end) for `function name(param[:type]){...}` or
    an arrow `name = (param[:type]) => {...}`; else None."""
    m = re.search(r"\bfunction\s+" + re.escape(name) + r"\s*\(\s*([A-Za-z_$]\w*)\s*(?::[^)=]*)?\)", san)
    if m:
        bo = san.find("{", m.end())
        if bo != -1:
            bc = balanced_span(san, bo)
            if bc != -1:
                return m.group(1), bo + 1, bc
    m = re.search(r"\b" + re.escape(name) + r"\s*=\s*(?:async\s*)?\(?\s*([A-Za-z_$]\w*)\s*(?::[^)]*)?\)?\s*=>", san)
    if m:
        bo = san.find("{", m.end())
        if bo != -1 and bo - m.end() < 40:
            bc = balanced_span(san, bo)
            if bc != -1:
                return m.group(1), bo + 1, bc
    return None


def in_dead_if(text, pos):
    """True if pos sits inside an if(...){...} block whose condition contains
    the boolean literal `false` (canonical dead-code spoof)."""
    best_cond = None
    for m in re.finditer(r"\bif\s*\(", text):
        co = m.end() - 1
        cc = balanced_span(text, co, "(", ")")
        if cc == -1:
            continue
        bo = text.find("{", cc)
        bc = balanced_span(text, bo) if bo != -1 else -1
        if bc != -1 and bo < pos < bc and (best_cond is None or m.start() > best_cond[0]):
            best_cond = (m.start(), text[co + 1:cc])
    if best_cond is None:
        return False
    return bool(re.search(r"\bfalse\b", best_cond[1]))


def real_subject(san, subj):
    """True if `subj` is config/process-env DATABASE_URL directly, OR a local
    var whose assignment RHS (in san) contains config/process-env DATABASE_URL.
    A local var assigned a STRING LITERAL has its RHS blanked by sanitize() ->
    no STRICT -> False (the constant-env defense)."""
    if re.fullmatch(STRICT, subj):
        return True
    m = re.search(r"\b" + re.escape(subj) + r"\s*=\s*([^;\n]*)", san)
    return bool(m and re.search(STRICT, m.group(1)))


def checkpoint_template_interp(orig, digest_var):
    """True if a backtick template literal in `orig` (original text) contains
    "checkpoint" and interpolates `digest_var` via ${...}. Templates keep
    their interpolation on the ORIGINAL text (sanitize blanks interiors)."""
    i, n = 0, len(orig)
    while i < n:
        if orig[i] != "`":
            i += 1
            continue
        j = i + 1
        while j < n:
            if orig[j] == "\\" and j + 1 < n:
                j += 2
                continue
            if orig[j] == "`":
                break
            j += 1
        tmpl = orig[i + 1:j]
        if "checkpoint" in tmpl.lower():
            for m in re.finditer(r"\$\{\s*([A-Za-z_$]\w*)", tmpl):
                if m.group(1) == digest_var:
                    return True
        i = j + 1
    return False


HASH_ASSIGN = (r"([A-Za-z_$]\w*)\s*=\s*createHash\s*\(\s*[^)]*\s*\)\s*\.\s*update"
               r"\s*\(\s*([A-Za-z_$][\w$.]*)\s*\)\s*(?:\.\s*\w+\s*\([^)]*\)\s*)*")

orig = open(PATH).read()
san = sanitize(orig)
assert len(san) == len(orig)

# ---- Path A: helper function hashing its param, DEFAULT = helper(STRICT) ----
for fm in re.finditer(r"\bfunction\s+([A-Za-z_$]\w*)\s*\(\s*([A-Za-z_$]\w*)\s*(?::[^)=]*)?\)", san):
    name, param = fm.group(1), fm.group(2)
    fd = func_def(san, name)
    if not fd:
        continue
    _, bs, be = fd
    body_san, body_orig = san[bs:be], orig[bs:be]
    if not re.search(r"createHash\s*\(\s*[^)]*\s*\)\s*\.\s*update\s*\(\s*"
                     + re.escape(param) + r"\s*\)", body_san):
        continue
    hm = re.search(HASH_ASSIGN, body_san)
    if not hm or hm.group(2) != param or in_dead_if(body_san, hm.start()):
        continue
    if not checkpoint_template_interp(body_orig, hm.group(1)):
        continue
    # DEFAULT = name(<STRICT>) or const checkpointVar = name(<STRICT>)
    # — direct config/process-env ref, NOT a local var
    dm = re.search(r"(?:DEFAULT_CHECKPOINT_PATH|(?:const|let|var)\s+\w*[Cc]heckpoint\w*)\s*=\s*"
                   + re.escape(name) + r"\s*\(\s*" + STRICT + r"\s*\)", san)
    if dm and not in_dead_if(san, dm.start()):
        sys.exit(0)

# ---- Path B: inline hash of a REAL subject into the checkpoint filename ----
for hm in re.finditer(HASH_ASSIGN, san):
    var, subj = hm.group(1), hm.group(2)
    if in_dead_if(san, hm.start()):
        continue
    if not real_subject(san, subj):
        continue
    dm = re.search(r"DEFAULT_CHECKPOINT_PATH\s*=", san)
    if not dm or in_dead_if(san, dm.start()):
        continue
    rhs_start = dm.end()
    semi = san.find(";", rhs_start)
    rhs_end = len(san) if semi == -1 else semi
    win_orig = orig[max(0, rhs_start - 400):rhs_end + 200]
    if checkpoint_template_interp(win_orig, var):
        sys.exit(0)

# ---- Path C: DEFAULT replaced by a helper fn — STRICT traced INSIDE the fn,
# fn INVOKED at a checkpoint usage site (observed valid agent fix, baseline
# re-grade 2026-07-25: lazy getDefaultCheckpointPath() shape) ----
for fm in re.finditer(r"\bfunction\s+(\w*[Cc]heckpoint\w*)\s*\([^)]*\)", san):
    name = fm.group(1)
    bo = san.find("{", fm.end())
    if bo == -1:
        continue
    bc = balanced_span(san, bo)
    if bc == -1:
        continue
    bs, be = bo + 1, bc
    body_san, body_orig = san[bs:be], orig[bs:be]
    # subject: STRICT directly, or a local assigned from STRICT inside the fn
    subj = None
    am = re.search(r"(?:const|let|var)\s+(\w+)\s*=\s*" + STRICT, body_san)
    if am and not in_dead_if(body_san, am.start()):
        subj = am.group(1)
    hm = None
    for cand in re.finditer(HASH_ASSIGN, body_san):
        if in_dead_if(body_san, cand.start()):
            continue
        if cand.group(2) == subj or re.fullmatch(STRICT, cand.group(2) or ""):
            hm = cand
            break
    if not hm:
        continue
    if not checkpoint_template_interp(body_orig, hm.group(1)):
        continue
    # invocation at a usage site (checkpointPath: fn(), DEFAULT = fn(),
    # or const/let checkpointPath = fn()), live code
    um = re.search(r"(checkpointPath\s*[:=]\s*|DEFAULT_CHECKPOINT_PATH\s*=\s*|(?:const|let|var)\s+\w*[Cc]heckpoint\w*\s*=\s*)"
                   + re.escape(name) + r"\s*\(", san)
    if um and not in_dead_if(san, um.start()):
        sys.exit(0)

# ---- Path D: argument-linked acceptance (review PR#15: ingredient co-occurrence
# was gameable). Requirements, all LIVE (dead-if guarded, strings blanked):
# (1) var = createHash(...).update(X) where X is env-rooted: X or X's assignment
#     RHS matches process.env/config .DATABASE_URL, or X reads `env.DATABASE_URL`
#     where `env` is a parameter defaulting to process.env;
# (2) a checkpoint-named template interpolates that hash var OR a call to the
#     hash's enclosing function.
STRICT_DOTTED = r"(?:process\.env|config)\s*\.\s*DATABASE_URL\b"
def env_rooted(subj, scope_san):
    if re.fullmatch(r"[A-Za-z_$][\w$]*", subj or ""):
        am = re.search(r"(?:const|let|var)\s+" + re.escape(subj) + r"\s*=\s*([^;\n]+)", scope_san)
        if am:
            rhs = am.group(1)
            if re.search(STRICT_DOTTED, rhs):
                return True
            em = re.match(r"\s*([A-Za-z_$][\w$]*)\s*\.\s*DATABASE_URL\b", rhs)
            if em and re.search(re.escape(em.group(1)) + r"\s*[:=][^,)\n]*process\.env", scope_san):
                return True
        # parameter-default form: `subj = process.env.DATABASE_URL ?? ...` (no const)
        if re.search(re.escape(subj) + r"\s*[:=][^;{\n]*" + STRICT_DOTTED, scope_san):
            return True
        return False
    return bool(re.fullmatch(r"\s*" + STRICT_DOTTED + r"\s*", subj or ""))

RETURN_HASH = (r"return\s+createHash\s*\(\s*[^)]*\s*\)\s*\.\s*update"
               r"\s*\(\s*([A-Za-z_$][\w$.]*)\s*\)")

cands = [(m, m.group(1), m.group(2)) for m in re.finditer(HASH_ASSIGN, san)]
cands += [(m, None, m.group(1)) for m in re.finditer(RETURN_HASH, san)]
for hm, var, subj in cands:
    if in_dead_if(san, hm.start()):
        continue
    # enclosing-function scope for the one-hop trace (fallback: whole file)
    fstart = san.rfind("function", 0, hm.start())
    fscope = san[fstart:hm.start() + 400] if fstart != -1 else san
    if not env_rooted(subj, fscope) and not env_rooted(subj, san):
        continue
    # (2a) template interpolates the hash var
    if var and checkpoint_template_interp(orig, var):
        sys.exit(0)
    # (2b) template interpolates a call to the enclosing function
    if fstart != -1:
        fnm = re.match(r"function\s+([A-Za-z_$][\w$]*)", san[fstart:])
        if fnm:
            for tm in re.finditer(r"`[^`\n]*checkpoint[^`\n]*\$\{\s*" + re.escape(fnm.group(1)) + r"\s*\(", orig, re.I):
                if not in_dead_if(san, tm.start()):
                    sys.exit(0)

# ---- Path E: scoped data flow, shape-independent (chela#766 c3f1) ----------
# Paths A-D accept a fixed set of code shapes. They reject equivalent fixes such
# as hashing `identity` = host:port/db parsed by `new URL(databaseUrl)` with
# credentials stripped, where `databaseUrl` defaults to process.env.DATABASE_URL.
# Path E follows the value instead of the shape. Three kinds of value:
#   T  env taint: STRICT, a name assigned from a tainted expression, a param
#      bound to a tainted value, a call of a function that returns one;
#   D  digest: createHash(...).update(<tainted>), or a name / param / call
#      that carries one;
#   P  path: a template literal whose static text contains "checkpoint" and
#      which interpolates a digest, or a name / param / call that carries one.
# Calls are judged per call, never per function: each call binds its own
# arguments to the callee's params BY POSITION (a missing argument takes the
# param's default), and the callee is evaluated with exactly that binding. So
# a tainted call elsewhere in the file never taints this call's params, and a
# tainted argument in the wrong position does not count.
#   U  use: a live `checkpointPath: <expr>` (or the `{ checkpointPath }`
#      shorthand) whose value is a path. The use site must run: outside any
#      function, or inside a function that is called from live code (its params
#      bound from that call); a `checkpointPath` key given to a logger/console
#      call is a log line, not a use.
# String literals and comments are blanked everywhere, inside `${...}` too, so
# a string is never tainted (the constant-env spoof). Dead `if (false)`
# regions are skipped.
# Rejected: no hash, a hash of a constant, a digest that only reaches a log, a
# scoped path function that the live use site never calls with an env value,
# and dead or never-called code.
# Documented residual: hashing an env-derived part that does not vary between
# databases (e.g. only the URL scheme) passes this lexer-grade check, and so
# does a scoped path chosen behind a constant-false ternary or a `checkpointPath`
# key on an object that is built but never passed on.
IDENT = r"[A-Za-z_$][\w$]*"


def scan_keep_interp(src, base=0):
    """Length-preserving: blank comments, '..' / ".." interiors and template
    STATIC text; keep ${...} expressions as code, scanned the same way
    (strings inside them are blanked too). Also returns every template as
    (start, end, static_text, [(expr_start, expr_end)]), offsets + base."""
    out, tmpls = list(src), []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i); j = n if j == -1 else j
            out[i:j] = " " * (j - i); i = j; continue
        if src.startswith("/*", i):
            j = src.find("*/", i + 2); j = n if j == -1 else j + 2
            out[i:j] = [ch if ch == "\n" else " " for ch in src[i:j]]; i = j; continue
        if c in "\"'":
            j = i + 1
            while j < n and src[j] != c:
                j += 2 if src[j] == "\\" else 1
            for k in range(i + 1, min(j, n)):
                out[k] = " "
            i = j + 1; continue
        if c == "`":
            j, static, interps = i + 1, [], []
            while j < n and src[j] != "`":
                if src[j] == "\\":
                    out[j:j + 2] = "  "; j += 2; continue
                if src.startswith("${", j):
                    k = balanced_span(src, j + 1)
                    k = n - 1 if k == -1 else k
                    inner, nested = scan_keep_interp(src[j + 2:k], base + j + 2)
                    out[j + 2:k] = inner
                    tmpls.extend(nested)
                    interps.append((base + j + 2, base + k)); j = k + 1; continue
                static.append(src[j]); out[j] = src[j] if src[j] == "\n" else " "; j += 1
            tmpls.append((base + i, base + j, "".join(static), interps)); i = j + 1; continue
        i += 1
    return "".join(out)[:n], tmpls


def split_args(text):
    parts, depth, cur = [], 0, 0
    for k, ch in enumerate(text):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append((cur, k)); cur = k + 1
    if text[cur:].strip():
        parts.append((cur, len(text)))
    return parts


def expr_end(text, start):
    """End of the expression starting at `start`: the first `;`, or `,` / `)`
    / `}` / newline at bracket depth 0."""
    depth = 0
    for k in range(start, len(text)):
        ch = text[k]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                return k
            depth -= 1
        elif ch == ";" or (depth == 0 and ch == "," and text[start:k].strip()):
            return k
        elif depth == 0 and ch == "\n" and text[start:k].strip():
            # a newline ends it unless the expression continues (method chain,
            # binary/ternary operator at either end of the line break)
            nxt = text[k:].lstrip()[:1]
            prv = text[start:k].rstrip()[-1:]
            if nxt not in tuple(".?:+-*/|&") and prv not in tuple("=+-*/|&?:,(."):
                return k
    return len(text)


s2, TEMPLATES = scan_keep_interp(orig)

# functions: (id, name, params[(name|None, default_span|None, position, prop|None, outer_default_span|None)],
#             sig_start, body_start, body_end, expr_body) — prop/outer default are set for a name
#             bound by a destructured object param `{ prop: name = d } = outer` (#803)
FUNCS = []
for m in re.finditer(r"\bfunction\s+(" + IDENT + r")\s*\(|\b(?:const|let|var)\s+(" + IDENT
                     + r")\s*(?::[^=;]+)?=\s*(?:async\s*)?\(", s2):
    po = m.end() - 1
    pc = balanced_span(s2, po, "(", ")")
    if pc == -1:
        continue
    rest = re.match(r"\s*(?::\s*[^={;]*)?\s*(=>)?\s*", s2[pc + 1:])
    arrow = bool(rest.group(1))
    if m.group(2) and not arrow:
        continue
    bo = pc + 1 + rest.end()
    if bo < len(s2) and s2[bo] == "{":
        bc = balanced_span(s2, bo)
        if bc == -1:
            continue
        body, expr_body = (bo + 1, bc), False
    elif arrow:
        body, expr_body = (bo, expr_end(s2, bo)), True
    else:
        continue
    params = []  # one entry per position, so binding stays aligned
    for i, (a, b) in enumerate(split_args(s2[po + 1:pc])):
        part = s2[po + 1 + a:po + 1 + b]
        pm = re.match(r"\s*(" + IDENT + r")\s*\??\s*(?::[^=]*)?(=(?![=>]))?", part)
        if pm:
            dflt = (po + 1 + a + pm.end(), po + 1 + b) if pm.group(2) else None
            params.append((pm.group(1), dflt, i, None, None)); continue
        ob = re.match(r"\s*\{", part)
        obc = balanced_span(s2, po + 1 + a + ob.end() - 1) if ob else -1
        if obc == -1 or obc >= po + 1 + b:
            params.append((None, None, i, None, None)); continue
        # destructured object param: bind each name, its inner default, and
        # the param's outer default (`= {...}`), all bound per call (#803)
        x0 = po + 1 + a + ob.end()
        om = re.match(r"\s*(?::[^=]*)?(=(?![=>]))?", s2[obc + 1:po + 1 + b])
        outer = (obc + 1 + om.end(), po + 1 + b) if om.group(1) else None
        for c, d in split_args(s2[x0:obc]):
            em = re.match(r"\s*(" + IDENT + r")\s*(?::\s*(" + IDENT + r"))?\s*(=(?![=>]))?", s2[x0 + c:x0 + d])
            if em:
                inner = (x0 + c + em.end(), x0 + d) if em.group(3) else None
                params.append((em.group(2) or em.group(1), inner, i, em.group(1), outer))
    FUNCS.append((len(FUNCS), m.group(1) or m.group(2), params, m.start(), body[0], body[1], expr_body))
FUNC_BY_ID = {f[0]: f for f in FUNCS}
FUNC_BY_NAME = {}
for f in FUNCS:
    FUNC_BY_NAME.setdefault(f[1], []).append(f)
PNAMES = {f[0]: {p[0] for p in f[2] if p[0]} for f in FUNCS}

_ENC = {}


def enclosing(pos):
    """Functions whose signature or body contains pos, innermost first."""
    if pos not in _ENC:
        _ENC[pos] = sorted((f for f in FUNCS if f[3] <= pos < f[5]), key=lambda f: -f[3])
    return _ENC[pos]


def owner(pos):
    """The scope that runs the code at pos ('TOP' or a function id), or None
    when pos is in a function's signature (a param default: bound per call)."""
    enc = enclosing(pos)
    if not enc:
        return "TOP"
    return None if enc[0][3] <= pos < enc[0][4] else enc[0][0]


DECLS = {}
for m in re.finditer(r"\b(?:const|let|var)\s+(" + IDENT + r")", s2):
    enc = enclosing(m.start(1))
    DECLS.setdefault(enc[0][0] if enc else "TOP", set()).add(m.group(1))


def resolve(name, pos):
    for f in enclosing(pos):
        if name in PNAMES[f[0]] or name in DECLS.get(f[0], ()):
            return (f[0], name)
    return ("TOP", name)


STRICT_RE = r"(?:process\.env|config)\s*\.\s*DATABASE_URL\b"
KINDS = "TDP"
TOP0 = ("TOP", frozenset())
# a context is (scope, frozenset of (param, kind)): one function evaluated with
# one binding of its params. STATE[ctx] = [T, D, P] sets of resolved names
# assigned in that scope; SUMM[ctx] = the kinds the function returns.
STATE, SUMM, EVAL = {}, {}, {}


def reg(ctx):
    if ctx not in STATE:
        STATE[ctx] = (set(), set(), set()); SUMM[ctx] = set()
    return ctx


def has(key, ctx, ki):
    kf, name = key
    if kf == ctx[0]:
        if kf != "TOP" and name in PNAMES[kf]:
            return (name, KINDS[ki]) in ctx[1]
        return key in STATE[reg(ctx)][ki]
    if kf == "TOP":
        return key in STATE[reg(TOP0)][ki]
    if name in PNAMES[kf]:  # an outer function's param, binding unknown here
        return False
    return key in STATE[reg((kf, frozenset()))][ki]


def names_in(a, b):
    for m in re.finditer(r"(?<![\w$.])(" + IDENT + r")", s2[a:b]):
        yield m.group(1), a + m.start(1)


UNKNOWN = "unknown"


def prop_value(x, y, prop):
    """Span of property `prop` in the object literal s2[x:y] (`prop: v` or the
    shorthand `prop`; the LAST definition wins, as at runtime), None when every
    entry parsed and `prop` is absent, or UNKNOWN when the object is not a
    literal of plain `IDENT[: value]` entries — a spread, a quoted / computed
    key or a method could define `prop`, so its value cannot be told (PR #1028
    round 1). Round 2: a `__proto__` key (inherited `prop`), any `/` (a regex
    literal can hide brackets from the splitter) and a comma-expression value
    are UNKNOWN too — only what the splitter reads confidently counts."""
    t = s2[x:y].lstrip()
    if not t.startswith("{") or "/" in t:
        return UNKNOWN  # a regex / division can hide brackets from the splitter
    ob = y - len(t)
    bc = balanced_span(s2, ob)
    if bc == -1 or s2[bc + 1:y].strip():
        return UNKNOWN
    found = None
    for c, d in split_args(s2[ob + 1:bc]):
        entry = s2[ob + 1 + c:ob + 1 + d]
        km = re.match(r"\s*(" + IDENT + r")\s*(?:(:)\s*|$)", entry)
        if not km or (not km.group(2) and entry.strip() != km.group(1)) or km.group(1) == "__proto__":
            return UNKNOWN  # `__proto__: {...}` supplies `prop` by inheritance
        if km.group(1) == prop:
            found = ((ob + 1 + c + km.end(), ob + 1 + d) if km.group(2)
                     else (ob + 1 + c + km.start(1), ob + 1 + c + km.end(1)))
    if found:
        v = s2[found[0]:found[1]].strip()
        while v.startswith("(") and balanced_span(v, 0, "(", ")") == len(v) - 1:
            v = v[1:-1].strip()
        if len(split_args(v)) > 1:
            return UNKNOWN  # comma expression: `(env, 'const')` yields 'const'
    return found


def bind(f, po, pc, ctx):
    """The binding a call `f(...)` (parens at po..pc, evaluated in ctx) gives
    f's params: argument i binds param i; a missing argument takes the
    param's default, evaluated in f's own scope. A name destructured from an
    object param takes the argument's property of that name, else the outer
    default's property, else its inner default (#803)."""
    args = split_args(s2[po + 1:pc])
    out = set()
    for pname, dflt, i, prop, outer in f[2]:
        if not pname:
            continue
        if prop is not None:
            src, cc = None, ctx
            if i < len(args):
                x, y = po + 1 + args[i][0], po + 1 + args[i][1]
                src = prop_value(x, y, prop)
            elif outer:
                src, cc = prop_value(outer[0], outer[1], prop), reg((f[0], frozenset()))
            if src is UNKNOWN:
                continue  # an object we cannot see into: binding unknown
            if src is None:
                if not dflt:
                    continue
                src, cc = dflt, reg((f[0], frozenset()))
            (x, y) = src
        elif i < len(args):
            x, y, cc = po + 1 + args[i][0], po + 1 + args[i][1], ctx
            if s2[x:y].lstrip().startswith("..."):
                continue
        elif dflt:
            (x, y), cc = dflt, reg((f[0], frozenset()))
        else:
            continue
        for ki in range(3):
            if value(x, y, cc, ki):
                out.add((pname, KINDS[ki]))
    return frozenset(out)


def calls_in(a, b, ctx, ki):
    """True if some call in [a, b) of a same-file function returns kind ki for
    the arguments it is given. Calls nested in another same-file call's
    arguments are judged through that call's binding, not on their own."""
    skip = -1
    for m in re.finditer(r"(?<![\w$.])(" + IDENT + r")\s*\(", s2[a:b]):
        p = a + m.start(1)
        if p < skip or m.group(1) not in FUNC_BY_NAME:
            continue
        po = a + m.end() - 1
        pc = balanced_span(s2, po, "(", ")")
        if pc == -1:
            continue
        skip = pc
        for f in FUNC_BY_NAME[m.group(1)]:
            if KINDS[ki] in SUMM[reg((f[0], bind(f, po, pc, ctx)))]:
                return True
    return False


def value(a, b, ctx, ki):
    """Is the expression s2[a:b], evaluated in ctx, of kind ki (0 T, 1 D, 2 P)?"""
    k = (a, b, ctx, ki)
    if k in EVAL:
        return EVAL[k]
    EVAL[k] = False  # a cycle reads False until the next sweep
    r = False
    if ki == 0:
        r = bool(re.search(STRICT_RE, s2[a:b]))
    elif ki == 1:
        for m in re.finditer(r"createHash\s*\([^)]*\)\s*\.\s*update\s*\(", s2[a:b]):
            po = a + m.end() - 1
            pc = balanced_span(s2, po, "(", ")")
            if pc != -1 and value(po + 1, pc, ctx, 0):
                r = True; break
    else:
        for t0, t1, static, interps in TEMPLATES:
            if a <= t0 < b and "checkpoint" in static.lower() and not in_dead_if(san, t0):
                if any(value(e0, e1, ctx, 1) for e0, e1 in interps):
                    r = True; break
    r = (r or any(has(resolve(nm, p), ctx, ki) for nm, p in names_in(a, b))
         or calls_in(a, b, ctx, ki))
    EVAL[k] = r
    return r


ASSIGN = re.compile(r"(?<![\w$.])(" + IDENT + r")\s*\??\s*(?::\s*[\w$<>\[\]|. ]+?)?\s*(?<![=!<>+\-*/%&|^])=(?![=>])")
ASSIGNS = []  # (scope, key, rhs_start, rhs_end)
for m in ASSIGN.finditer(s2):
    sc = owner(m.start(1))
    if sc is None or in_dead_if(san, m.start()):
        continue
    a = m.end()
    ASSIGNS.append((sc, resolve(m.group(1), m.start(1)), a, expr_end(s2, a)))
RETS = {}  # function id -> return expression spans
for f in FUNCS:
    rets = [(f[4], f[5])] if f[6] else []
    for m in re.finditer(r"\breturn\b", s2[f[4]:f[5]]):
        p = f[4] + m.end()
        if owner(p) == f[0] and not in_dead_if(san, p):
            rets.append((p, expr_end(s2, p)))
    RETS[f[0]] = rets


def sweep():
    """One pass over every known context; True if anything grew (a new
    context registered during the pass counts, so it gets evaluated)."""
    EVAL.clear()
    n0 = len(STATE)
    changed = False
    for ctx in list(STATE):
        sets = STATE[ctx]
        for sc, key, a, b in ASSIGNS:
            if sc != ctx[0]:
                continue
            for ki in range(3):
                if key not in sets[ki] and value(a, b, ctx, ki):
                    sets[ki].add(key); changed = True
        if ctx[0] != "TOP":
            for a, b in RETS[ctx[0]]:
                for ki in range(3):
                    if KINDS[ki] not in SUMM[ctx] and value(a, b, ctx, ki):
                        SUMM[ctx].add(KINDS[ki]); changed = True
    return changed or len(STATE) != n0


def live_calls(f):
    """Positions (po, pc) of live calls of f outside f itself."""
    for m in re.finditer(r"(?<![\w$.])" + re.escape(f[1]) + r"\s*\(", s2):
        if f[3] <= m.start() < f[5] or in_dead_if(san, m.start()) or owner(m.start()) is None:
            continue
        po = m.end() - 1
        pc = balanced_span(s2, po, "(", ")")
        if pc != -1:
            yield m.start(), po, pc


def run_contexts(scope, depth=0):
    """The contexts the code of `scope` runs in: TOP itself, or one per live
    call of the function (params bound from that call, the caller's own
    contexts resolved the same way, up to 3 levels). Never called -> none."""
    if scope == "TOP":
        return [reg(TOP0)]
    if depth >= 3:
        return []
    f = FUNC_BY_ID[scope]
    out = []
    for p, po, pc in live_calls(f):
        for cctx in run_contexts(owner(p), depth + 1):
            out.append(reg((scope, bind(f, po, pc, cctx))))
    return out


def in_log_call(u):
    """True if the object holding pos u is an argument of logger.x(...) /
    console.x(...)."""
    depth = 0
    for k in range(u - 1, -1, -1):
        ch = s2[k]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            if depth:
                depth -= 1; continue
            if ch == "(":
                return bool(re.search(r"\b(?:logger|console)\s*\.\s*" + IDENT + r"\s*$", s2[max(0, k - 80):k]))
            if ch == "{" and re.search(r"(?:\)|=>)\s*$", s2[max(0, k - 40):k]):
                return False  # a block, not an object literal
    return False


# U: the live use site, `checkpointPath: <expr>` or the shorthand `{ checkpointPath }`
USES = [(m.start(), m.end(), expr_end(s2, m.end()))
        for m in re.finditer(r"\bcheckpointPath\s*:\s*", s2)]
USES += [(m.start(), m.start(), m.end())
         for m in re.finditer(r"(?<=[{,])\s*\bcheckpointPath\b(?=\s*[,}])", s2)]
USES = [(u, a, b) for u, a, b in USES
        if not in_dead_if(san, u) and not re.match(r"\s*string\b", s2[a:b])
        and owner(u) is not None and not in_log_call(u)]

reg(TOP0)
ok = False
for _ in range(60):
    for _s in range(200):
        if not sweep():
            break
    before = len(STATE)
    EVAL.clear()
    ok = any(value(a, b, ctx, 2) for u, a, b in USES for ctx in run_contexts(owner(u)))
    if len(STATE) == before:
        break
else:
    print("check_b3: Path E did not converge; treating as not scoped", file=sys.stderr)
    ok = False
sys.exit(0 if ok else 1)
