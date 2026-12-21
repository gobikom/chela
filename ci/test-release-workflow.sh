#!/usr/bin/env bash
# Shape guard for .github/workflows/release.yml (chela#272).
#
# The release workflow builds the binaries users run, so it is held to a fixed shape. This
# fails when the file is missing or drifts from any rule below; a new shape has to be added
# here, in review, before it can ship:
#   W1  triggers are exactly push (tags only, no branches) and workflow_dispatch: no
#       PR-derived event, no branch push, no schedule.
#   W2  top-level `permissions` is exactly {contents: read}.
#   W3  every job runs on a literal GitHub-hosted label (ubuntu-NN[.NN][-arm], macos-NN[-intel]),
#       directly or through `${{ matrix.<key> }}` over a plain `include` list of such labels.
#       Never self-hosted, never `latest` (the glibc floor is the oldest image on purpose).
#   W4  the only write permissions anywhere are `id-token: write` and `attestations: write`,
#       and only on the jobs that attest (build, checksums); `contents` is never above read.
#   W5  no `secrets.` reference and no `secrets:` key: signing is keyless.
#   W6  no cache action (actions/cache, Swatinem/rust-cache, setup-* `cache:` input): a
#       poisoned cache must not reach a release binary.
#   W7  every `uses:` is owner/repo@<40 hex>: no tag, branch, local path or docker image.
#   W8  every actions/checkout sets `persist-credentials: false`.
#   W9  the jobs verify, build and checksums exist; the build matrix is exactly the four
#       agreed targets; build and checksums each run actions/attest-build-provenance.
#   W10 the words `self-hosted` and `goko` appear nowhere in the file.
# Mutations R1-R17 below prove each rule rejects what it should. `contents: write` and
# `${{ }}` inside `run:` are refused by scripts/workflow-ref-write-gate.sh and
# scripts/workflow-injection-gate.sh; W2/W4 repeat the first so this file fails on its own.
# Plain `python3` (not -I), as in ci/test-runs-on-split.sh; missing PyYAML fails closed (2).
# Exit codes: 0 = clean, 1 = violation, 2 = could not check. Never a skip.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 - <<'PY'
import copy, re, sys

try:
    import yaml
except ImportError:
    print("RELEASE-WORKFLOW FAIL: PyYAML is required (fail closed)")
    sys.exit(2)

PATH = ".github/workflows/release.yml"
HOSTED = re.compile(r"^(ubuntu|macos)-[0-9]+(\.[0-9]+)?(-arm|-intel)?$")
MATRIX = re.compile(r"^\$\{\{ matrix\.([A-Za-z_][A-Za-z0-9_-]*) \}\}$")
PINNED = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")
TARGETS = {"x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu",
           "aarch64-apple-darwin", "x86_64-apple-darwin"}
ATTEST_JOBS = {"build", "checksums"}
ATTEST_WRITES = {"id-token", "attestations"}
ATTEST_USES = re.compile(r"^actions/attest-build-provenance@[0-9a-f]{40}$")


def triggers(doc):
    return doc.get("on", doc.get(True))


def uses_of(doc):
    for jid, job in (doc.get("jobs") or {}).items():
        for step in (job.get("steps") or []):
            if isinstance(step, dict) and "uses" in step:
                yield jid, step


def check(doc, text):
    f = []
    if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict):
        return ["not a workflow mapping with jobs"]
    # W1
    on = triggers(doc)
    if not isinstance(on, dict) or set(on) != {"push", "workflow_dispatch"}:
        f.append(f"W1: triggers are {sorted(on) if isinstance(on, dict) else on!r}, want push + workflow_dispatch")
    else:
        push = on["push"]
        if not isinstance(push, dict) or set(push) != {"tags"} or not push["tags"]:
            f.append(f"W1: push must carry `tags` only, got {push!r}")
    # W2
    if doc.get("permissions") != {"contents": "read"}:
        f.append(f"W2: top-level permissions are {doc.get('permissions')!r}, want {{contents: read}}")
    jobs = doc["jobs"]
    # W9
    for need in ("verify", "build", "checksums"):
        if need not in jobs:
            f.append(f"W9: job {need} is missing")
    for jid, job in jobs.items():
        where = f"job {jid}"
        # W3
        ro = job.get("runs-on")
        if "uses" in job:
            f.append(f"W3: {where} is a reusable workflow; its runner is not visible here")
        elif isinstance(ro, str) and MATRIX.match(ro):
            key = MATRIX.match(ro).group(1)
            matrix = (job.get("strategy") or {}).get("matrix")
            if not isinstance(matrix, dict) or set(matrix) - {"include"} or not isinstance(matrix.get("include"), list):
                f.append(f"W3: {where} matrix must be a plain include list")
            else:
                for entry in matrix["include"]:
                    label = entry.get(key) if isinstance(entry, dict) else None
                    if not isinstance(label, str) or not HOSTED.match(label):
                        f.append(f"W3: {where} matrix {key} {label!r} is not a hosted label")
        elif not isinstance(ro, str) or not HOSTED.match(ro):
            f.append(f"W3: {where} runs-on {ro!r} is not a literal GitHub-hosted label")
        # W4
        perms = job.get("permissions")
        if perms is not None:
            if not isinstance(perms, dict):
                f.append(f"W4: {where} permissions {perms!r} is not a mapping")
            else:
                if perms.get("contents") != "read":
                    f.append(f"W4: {where} contents is {perms.get('contents')!r}, want read")
                for k, v in perms.items():
                    if k == "contents":
                        continue
                    if v != "write" or k not in ATTEST_WRITES:
                        f.append(f"W4: {where} grants {k}: {v}")
                    elif jid not in ATTEST_JOBS:
                        f.append(f"W4: {where} must not grant {k}: write (only {sorted(ATTEST_JOBS)})")
        elif jid in ATTEST_JOBS:
            f.append(f"W4: {where} must declare its permissions (contents: read, id-token + attestations: write)")
        if jid in ATTEST_JOBS and isinstance(perms, dict) and {k for k, v in perms.items() if v == "write"} != ATTEST_WRITES:
            f.append(f"W4: {where} must write exactly {sorted(ATTEST_WRITES)}")
    # W5
    if re.search(r"\bsecrets\b", text):
        f.append("W5: the file mentions `secrets`")
    # W6, W7, W8
    for jid, step in uses_of(doc):
        u = step["uses"]
        if not isinstance(u, str) or not PINNED.match(u):
            f.append(f"W7: job {jid} uses {u!r}, not owner/repo@<40 hex>")
            continue
        low = u.lower()
        if "cache" in low:
            f.append(f"W6: job {jid} uses a cache action {u}")
        if u.startswith("actions/checkout@"):
            if (step.get("with") or {}).get("persist-credentials") is not False:
                f.append(f"W8: job {jid} checkout does not set persist-credentials: false")
        if re.match(r"^actions/setup-", u) and "cache" in (step.get("with") or {}):
            f.append(f"W6: job {jid} sets a cache input on {u}")
    # W9
    build = jobs.get("build") or {}
    matrix = ((build.get("strategy") or {}).get("matrix") or {}).get("include")
    got = {e.get("target") for e in matrix} if isinstance(matrix, list) else set()
    if got != TARGETS or (isinstance(matrix, list) and len(matrix) != len(TARGETS)):
        f.append(f"W9: build targets are {sorted(map(str, got))}, want {sorted(TARGETS)}")
    for jid in sorted(ATTEST_JOBS & set(jobs)):
        if not any(ATTEST_USES.match(str(s.get("uses", ""))) for s in (jobs[jid].get("steps") or []) if isinstance(s, dict)):
            f.append(f"W9: job {jid} does not run actions/attest-build-provenance")
    # W10
    for word in ("self-hosted", "goko"):
        if word in text:
            f.append(f"W10: the file mentions `{word}`")
    return f


try:
    text = open(PATH).read()
except OSError as e:
    print(f"RELEASE-WORKFLOW FAIL: {PATH} is missing or unreadable ({e})")
    sys.exit(1)
try:
    doc = yaml.safe_load(text)
except yaml.YAMLError as e:
    print(f"RELEASE-WORKFLOW FAIL: {PATH} does not parse ({e})")
    sys.exit(2)

bad = check(doc, text)
if bad:
    print(f"RELEASE-WORKFLOW FAIL: {PATH} breaks {len(bad)} rule(s):")
    for b in bad:
        print("  - " + b)
    sys.exit(1)


# Mutation proofs: each edit must turn the check red, and name the rule it is for.
def mutate(name, rule, edit, text_edit=None):
    d = copy.deepcopy(doc)
    t = text
    edit(d)
    if text_edit:
        t = text_edit(t)
    found = check(d, t)
    if not any(x.startswith(rule + ":") for x in found):
        print(f"RELEASE-WORKFLOW FAIL: mutation {name} did not trip {rule} (got {found})")
        sys.exit(1)


def on_of(d):
    return d["on"] if "on" in d else d[True]


def first_step(d, job, prefix):
    for s in d["jobs"][job]["steps"]:
        if str(s.get("uses", "")).startswith(prefix):
            return s
    raise SystemExit(f"RELEASE-WORKFLOW FAIL: fixture step {prefix} not found in {job}")


mutate("R1 add pull_request", "W1", lambda d: on_of(d).update(pull_request={}))
mutate("R2 add push branches", "W1", lambda d: on_of(d)["push"].update(branches=["main"]))
mutate("R3 add schedule", "W1", lambda d: on_of(d).update(schedule=[{"cron": "0 0 * * *"}]))
mutate("R4 top-level contents write", "W2", lambda d: d["permissions"].update(contents="write"))
mutate("R5 self-hosted runner list", "W3", lambda d: d["jobs"]["verify"].update({"runs-on": ["self-hosted", "goko"]}))
mutate("R6 self-hosted matrix entry", "W3",
       lambda d: d["jobs"]["build"]["strategy"]["matrix"]["include"][0].update(os="goko-runner"))
mutate("R7 latest label", "W3", lambda d: d["jobs"]["verify"].update({"runs-on": "ubuntu-latest"}))
mutate("R8 job contents write", "W4", lambda d: d["jobs"]["verify"]["permissions"].update(contents="write"))
mutate("R9 id-token on verify", "W4", lambda d: d["jobs"]["verify"]["permissions"].update({"id-token": "write"}))
mutate("R10 extra write on build", "W4", lambda d: d["jobs"]["build"]["permissions"].update(packages="write"))
mutate("R11 secrets reference", "W5", lambda d: None, lambda t: t + "\n# token: ${{ secrets.RELEASE_TOKEN }}\n")
mutate("R12 rust-cache", "W6",
       lambda d: d["jobs"]["build"]["steps"].append({"uses": "Swatinem/rust-cache@" + "a" * 40}))
mutate("R13 unpinned uses", "W7", lambda d: first_step(d, "build", "actions/upload-artifact@").update(uses="actions/upload-artifact@v4"))
mutate("R14 checkout keeps credentials", "W8", lambda d: first_step(d, "build", "actions/checkout@")["with"].pop("persist-credentials"))
mutate("R15 build target dropped", "W9", lambda d: d["jobs"]["build"]["strategy"]["matrix"]["include"].pop())
mutate("R16 checksums not attested", "W9",
       lambda d: d["jobs"]["checksums"]["steps"].remove(first_step(d, "checksums", "actions/attest-build-provenance@")))
mutate("R17 goko mentioned", "W10", lambda d: None, lambda t: t + "\n# runs on goko\n")
print("release workflow shape: ok (10 rules, 17 mutations red)")
PY
