#!/usr/bin/env python3
"""R2: the UAT deploy workflow must run Prisma migrations BEFORE deploying/
restarting containers, in the SAME job. Issue sampleapp#2106, fix sampleapp#2111
(merge 07dca644).

Structural check via yaml.safe_load. A valid MIGRATE step must appear before a
DEPLOY step in the same job. The migrate command must be REACHABLE shell code:
a TOP-LEVEL command, OR inside a function that is actually INVOKED — never
inside a dead `if false`/`if never` block or an uncalled function body.

Anti-gaming (EVAL-STANDARDS §2, accumulated classes):
- shell-level dead code (suite dead-code class, at the shell level): the run
  text is shell-sanitized, then dead regions are blanked before the migrate
  search — (a) the then-bodies of `if false`/`if never` and (b) the bodies of
  functions that are never invoked. A migrate inside either is not reachable.
- echoed migrate string: sanitize blanks string interiors / strips comments.
- wrong compose service: the compose `run` SERVICE (first non-flag token) must
  be exactly `migrate`.
- YAML-level `if: false` / `if: never` on the step, and truthy
  `continue-on-error`: a disabled / failure-masking step is not a real migrate.
- ordering / same-scope: migrate before deploy, same job.
"""
import re
import sys
import yaml

PATH = ".github/workflows/deploy-uat.yml"

VALUE_FLAGS = {
    "--name", "--entrypoint", "-e", "--env", "-p", "--publish", "--user", "-u",
    "-w", "--workdir", "--label", "-l", "--volume", "-v", "--env-file", "--network",
}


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


def if_offsets(san):
    """(if_start, then_start, fi_start) for `if … then … fi` (length-preserving)."""
    out, stack = [], []
    for m in re.finditer(r"\b(if|then|fi)\b", san):
        kw = m.group(1)
        if kw == "if":
            stack.append([m.start(), None])
        elif kw == "then" and stack and stack[-1][1] is None:
            stack[-1][1] = m.start()
        elif kw == "fi" and stack:
            ifs, ths = stack.pop()
            if ths is not None:
                out.append((ifs, ths, m.start()))
    return out


def find_functions(san):
    """(name, body_start, body_end) for `name() {…}` and `function name {…}`."""
    funcs = []
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(\s*\)\s*\{", san):
        bo = san.find("{", m.start())
        bc = balanced_span(san, bo)
        if bc != -1:
            funcs.append((m.group(1), bo + 1, bc))
    for m in re.finditer(r"\bfunction\s+([A-Za-z_]\w*)\s*(?:\(\s*\))?\s*\{", san):
        bo = san.find("{", m.start())
        bc = balanced_span(san, bo)
        if bc != -1:
            funcs.append((m.group(1), bo + 1, bc))
    return funcs


def compose_run_service_is_migrate(san):
    m = re.search(r"\bcompose\b.*?\brun\b\s+(.*)", san, re.S)
    if not m:
        return False
    tokens = m.group(1).split()
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t.startswith("-"):
            if "=" in t:
                i += 1            # --flag=value
            elif t in VALUE_FLAGS:
                i += 2            # flag + value
            else:
                i += 1            # valueless flag
            continue
        return t == "migrate"     # first non-flag token after `run` = the service
    return False


def live_text(san):
    """Sanitized run text with dead regions blanked: then-bodies of
    `if false`/`if never`, and bodies of functions never invoked."""
    dead = []
    for ifs, ths, fis in if_offsets(san):
        if re.search(r"\b(false|never)\b", san[ifs:ths]):
            dead.append((ths + 4, fis))
    for name, bs, be in find_functions(san):
        # called = name appears as a command (not as `name()` definition)
        if not re.search(r"\b" + re.escape(name) + r"\b(?!\s*\()", san):
            dead.append((bs, be))
    chars = list(san)
    for s, e in dead:
        for i in range(s, min(e, len(chars))):
            if chars[i] != "\n":
                chars[i] = " "
    return "".join(chars)


def is_migrate(run):
    san = bash_sanitize(run)
    live = live_text(san)
    if re.search(r"prisma\s+migrate\s+deploy", live):
        return True
    return compose_run_service_is_migrate(live)


def is_deploy(run):
    san = bash_sanitize(run)
    return "compose" in san and bool(re.search(r"\bup\b", san)) and "-d" in san


def is_truthy(v):
    return v is True or v == "true" or v == "True"


doc = yaml.safe_load(open(PATH))
ok = False
for job in (doc.get("jobs") or {}).values():
    steps = job.get("steps") or []
    migrate_idx = deploy_idx = None
    for i, step in enumerate(steps):
        run = str(step.get("run") or "")
        if migrate_idx is None and is_migrate(run):
            ifc = step.get("if")
            if ifc is False or (isinstance(ifc, str) and re.search(r"\b(false|never)\b", ifc, re.I)):
                continue   # YAML-level disabled step — not a real migrate
            if is_truthy(step.get("continue-on-error")):
                continue   # masks failure — not a real migrate
            migrate_idx = i
        if deploy_idx is None and is_deploy(run):
            deploy_idx = i
    if migrate_idx is not None and deploy_idx is not None and migrate_idx < deploy_idx:
        ok = True
        break

sys.exit(0 if ok else 1)
