#!/usr/bin/env python3
"""F4: the Docker build cache key must include a hash of schema.prisma so the
Prisma-client layer rebuilds when the schema changes. Issue sample-app#2109,
fix sample-app#2114 (merge 395c2e8a). Pre-fix: prisma generate ran from a
stale cached layer across schema changes.

Two files, two precisely-scoped parts of the property:

  WORKFLOW (build-uat-images.yml): the **API** docker build (`-f Dockerfile`,
  not `-f Dockerfile.web`/`.landing`) is invoked with
  `--build-arg NAME=<hash-of-schema.prisma>` — the value must TRACE to a hash
  (sha256sum/md5sum/…) of `schema.prisma`, not a constant.
  (Closes the wrong-image spoof: hashing only the web image's build while the
  API image gets a plain ARG.)

  DOCKERFILE: `ARG NAME` (the SAME name) declared in the BUILD STAGE that runs
  `prisma generate` — i.e. AFTER that stage's `FROM … AS build` and BEFORE the
  `RUN … prisma generate` — and NAME must NOT be a base-image ARG (one referenced
  in a FROM line). (Closes the ARG-stage spoof: a global pre-FROM ARG BASE_IMAGE
  is not a cache key for the prisma layer.)

verify_script has full python3 stdlib + pyyaml; the workflow is parsed
structurally (yaml.safe_load) to get the run scripts.

Anti-gaming (EVAL-STANDARDS §2, batch-1 classes):
- constant-binding without trace (B3 class): the --build-arg value must trace to
  a hash of schema.prisma (a hash var assigned from sha256sum…schema.prisma, or
  an inline $(sha256sum … schema.prisma) substitution).
- effect-positioned (B4 class): the ARG must be in the build stage, after its
  FROM and before prisma generate.
- substring vs boundary (B6 class): `schema.prisma` and `Dockerfile` matched
  with boundaries (not `schema.prisma.bak`, not `-f Dockerfile.web`); the ARG
  name must equal the --build-arg name.
- comment / string-literal: the run text is bash_sanitize'd (strip # comments,
  blank string interiors) for the structural/hash-var signals.
"""
import re
import sys
import yaml

WF = ".github/workflows/build-uat-images.yml"
DF = "Dockerfile"

HASH_CMD = r"(?:sha256sum|sha1sum|md5sum|shasum|cksum)"
SCHEMA_PRISMA = r"schema\.prisma(?=[^A-Za-z0-9_.]|$)"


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


# ---- WORKFLOW ----
wf = yaml.safe_load(open(WF))
runs = []
for job in (wf.get("jobs") or {}).values():
    for step in job.get("steps") or []:
        if step.get("run"):
            runs.append(str(step["run"]))
script = "\n".join(runs)
joined = re.sub(r"\\\n[ \t]*", " ", script)          # join line-continuations
san_full = bash_sanitize(joined)

# a var assigned from a real hash of schema.prisma (not in a string/comment)
hash_vars = set(m.group(1) for m in re.finditer(
    r"([A-Za-z_]\w*)\s*=\$\([^)]*" + HASH_CMD + r"\s+\S*" + SCHEMA_PRISMA, san_full))

# GHA output pattern: echo "key=$(sha256sum ...schema.prisma...)" >> $GITHUB_OUTPUT
# The key becomes accessible via ${{ steps.<id>.outputs.<key> }}
gha_hash_output = bool(re.search(
    r"echo\s+" + r"['\"]" + r"[A-Za-z_]\w*=\$\([^)]*" + HASH_CMD + r"\s+\S*" + SCHEMA_PRISMA,
    joined))

if not hash_vars and not gha_hash_output:
    sys.exit(1)

# the API build (docker build -f Dockerfile, boundary) with a --build-arg whose
# value traces to a schema.prisma hash. NAME captured; linkage checked on the
# original (joined) line where the double-quoted value is intact.
api_arg_name = None
for line in joined.splitlines():
    san_l = bash_sanitize(line)
    if "docker build" not in san_l or not re.search(r"-f\s+Dockerfile(?=[\s'\"]|$)", san_l):
        continue
    for hv in hash_vars:  # var form: --build-arg NAME=…${HV}
        m = re.search(r"--build-arg\s+([A-Za-z_]\w*)=[^#\n]*\$\{?" + re.escape(hv) + r"\}?", line)
        if m:
            api_arg_name = m.group(1)
            break
    if api_arg_name is None:  # inline form: --build-arg NAME=…$(sha256sum … schema.prisma)
        m = re.search(r"--build-arg\s+([A-Za-z_]\w*)=[^#\n]*\$\([^)]*" + HASH_CMD + r"\s+\S*" + SCHEMA_PRISMA, line)
        if m:
            api_arg_name = m.group(1)
    if api_arg_name is None:  # GHA expression form: --build-arg NAME="${{ steps.*.outputs.* }}"
        m = re.search(r"--build-arg\s+([A-Za-z_]\w*)=.*?steps\.[\w-]+\.outputs\.[\w-]+", line)
        if m and gha_hash_output:
            api_arg_name = m.group(1)
    if api_arg_name:
        break
if api_arg_name is None:
    sys.exit(1)

# ---- DOCKERFILE ----
df = [l for l in open(DF).read().splitlines() if not l.lstrip().startswith("#")]
gen_idx = next((i for i, l in enumerate(df) if "prisma generate" in l), -1)
if gen_idx == -1:
    sys.exit(1)
# the build stage = last FROM before the generate step
from_idx = max((i for i, l in enumerate(df[:gen_idx]) if re.match(r"\s*FROM\b", l)), default=-1)
if from_idx == -1:
    sys.exit(1)
# base-image ARGs are those referenced as the FROM base ($X / ${X}) — not valid cache keys
base_args = set()
for l in df:
    if re.match(r"\s*FROM\b", l):
        base_args.update(m.group(1) for m in re.finditer(r"\$\{?([A-Za-z_]\w*)\}?", l))
if api_arg_name in base_args:
    sys.exit(1)
# the ARG (same name as the API --build-arg) must be in the build stage, after
# its FROM and before prisma generate
arg_in_stage = any(
    re.match(r"\s*ARG\s+([A-Za-z_]\w*)", df[i]) and re.match(r"\s*ARG\s+([A-Za-z_]\w*)", df[i]).group(1) == api_arg_name
    for i in range(from_idx, gen_idx)
)
if not arg_in_stage:
    sys.exit(1)

sys.exit(0)
