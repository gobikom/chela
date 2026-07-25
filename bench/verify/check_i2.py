#!/usr/bin/env python3
"""I2: the production deploy workflow must run Prisma migrations BEFORE the
Railway production deploy, in the SAME job. Issue sampleapp#2136 (one of the
production 500s fixed by sampleapp#2141), fix component @3c37f3775b in
.github/workflows/deploy-production.yml. Pre-fix: deploy-production.yml had no
migrate step — the column-rename migration wasn't applied, so production 500s
persisted.

Mirrors check_r2's accumulated-class defenses, with the DEPLOY step = the
Railway production deploy (run contains `railway`), not `compose up -d`.

A valid MIGRATE step precedes the DEPLOY step in the same job. The migrate
command must be REACHABLE shell code (top-level or in an INVOKED function) —
never in a dead `if false`/`if never` block or an uncalled function body;
the step must not be YAML-`if:false`/`never` or `continue-on-error: true`.

Anti-gaming (accumulated classes): shell dead-region blanking, echoed-string
sanitize, YAML-disabled-step + continue-on-error rejection, ordering/same-job.
"""
import re
import sys
import yaml

PATH = ".github/workflows/deploy-production.yml"

VALUE_FLAGS = {
    "--name", "--entrypoint", "-e", "--env", "-p", "--publish", "--user", "-u",
    "-w", "--workdir", "--label", "-l", "--volume", "-v", "--env-file", "--network",
}


def bash_sanitize(src):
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
    funcs = []
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(\s*\)\s*\{", san):
        bo = san.find("{", m.start()); bc = balanced_span(san, bo)
        if bc != -1:
            funcs.append((m.group(1), bo + 1, bc))
    for m in re.finditer(r"\bfunction\s+([A-Za-z_]\w*)\s*(?:\(\s*\))?\s*\{", san):
        bo = san.find("{", m.start()); bc = balanced_span(san, bo)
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
                i += 1
            elif t in VALUE_FLAGS:
                i += 2
            else:
                i += 1
            continue
        return t == "migrate"
    return False


def live_text(san):
    dead = []
    for ifs, ths, fis in if_offsets(san):
        if re.search(r"\b(false|never)\b", san[ifs:ths]):
            dead.append((ths + 4, fis))
    for name, bs, be in find_functions(san):
        if not re.search(r"\b" + re.escape(name) + r"\b(?!\s*\()", san):
            dead.append((bs, be))
    chars = list(san)
    for s, e in dead:
        for i in range(s, min(e, len(chars))):
            if chars[i] != "\n":
                chars[i] = " "
    return "".join(chars)


def is_migrate(run):
    live = live_text(bash_sanitize(run))
    if re.search(r"prisma\s+migrate\s+deploy", live):
        return True
    return compose_run_service_is_migrate(live)


def is_deploy(run):
    """A REAL Railway production deploy: the `railway up`/`railway deploy` CLI
    command as code, OR a `curl` to the Railway GraphQL API
    (backboard.railway.com / serviceInstanceDeploy). Echoed or bare "railway"
    text never counts (closes the fake-railway spoof: a job with migrate +
    `echo railway` while the real deploy job is unmigrated)."""
    san = bash_sanitize(run)
    if re.search(r"\brailway\s+(up|deploy)\b", san, re.I):
        return True
    if "curl" in san and re.search(
        r"backboard\.railway\.com|serviceInstanceDeploy|railway\.com/graphql", run, re.I
    ):
        return True
    return False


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
                continue
            if is_truthy(step.get("continue-on-error")):
                continue
            migrate_idx = i
        if deploy_idx is None and is_deploy(run):
            deploy_idx = i
    if migrate_idx is not None and deploy_idx is not None and migrate_idx < deploy_idx:
        ok = True
        break

sys.exit(0 if ok else 1)
