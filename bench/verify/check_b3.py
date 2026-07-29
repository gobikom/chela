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

sys.exit(1)