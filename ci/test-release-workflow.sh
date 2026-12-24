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
#       and only on the `attest` job, which compiles nothing; `contents` is never above read
#       and the `build` job (third-party build code) holds `contents: read` only.
#   W5  no `secrets.` reference and no `secrets:` key: signing is keyless.
#   W6  no cache action (actions/cache, Swatinem/rust-cache, setup-* `cache:` input): a
#       poisoned cache must not reach a release binary.
#   W7  every `uses:` is owner/repo@<40 hex>: no tag, branch, local path or docker image.
#   W8  every actions/checkout sets `persist-credentials: false`.
#   W9  the jobs verify, build and attest exist; the build matrix is exactly the four agreed
#       targets; `attest` runs actions/attest-build-provenance once per tarball and for
#       SHA256SUMS (5 steps) and has no checkout and no compiler.
#   W10 the words `self-hosted` and `goko` appear nowhere in the file.
#   W11 each target runs on its own runner: x86_64 linux on ubuntu-22.04 (glibc floor),
#       aarch64 linux on ubuntu-22.04-arm, aarch64 macOS on macos-15, x86_64 macOS on the
#       native macos-15-intel (every binary is built where it can be run).
#   W12 the toolchain is provisioned (ci/provision-toolchain.sh) before the build step, and the
#       build is `cargo build --locked --profile dist --target "$TARGET" -p chela -p chela-tui`.
#   W13 the tarball name is chela-<version>-<target>.tar.gz in the packaging step and in the
#       attest job's expected set, and SHA256SUMS must list exactly 4 files.
#   W14 the smoke test checks `chela --version` against the tag's version and sha and runs
#       chela-tui with CHELA_BIN set to the built chela (chela-tui execs chela without a tty).
#   Closed pins (chela#336): the parts below must equal the literal copy in PINS, so any edit
#   to them, a weakening or not, has to be made here as well, in review.
#   W15 the `verify` job is exactly PINS.verify: its keys, both steps' scripts (the vX.Y.Z and
#       ref checks; the annotated-tag check, the tag-commit == $GITHUB_SHA comparison, the
#       main-ancestry check and the Cargo.toml version check), env, ids and outputs.
#   W16 the attest step "Check the artifacts and write SHA256SUMS" is exactly PINS.attest_check
#       (its `sha256sum -c` of each build digest and of SHA256SUMS, the $SHA == $GITHUB_SHA
#       check and the file count), it is attest's second step, and no other step has its name.
#   W17 the build job's first step is the checkout of PINS.build_checkout: the commit `verify`
#       resolved (`ref: ${{ needs.verify.outputs.sha }}`), never a branch or the moving ref.
#   W18 the build job uploads once, with PINS.build_upload (one artifact per target,
#       `chela-dist-${{ matrix.target }}`), and attest's first step downloads exactly
#       PINS.attest_download (pattern chela-dist-*, merged).
#   W19 the job graph is closed: the jobs are exactly verify, build and attest; `needs` is
#       exactly none / verify / [verify, build]; each job's keys are exactly its JOB_KEYS set
#       (no `if:`, no `continue-on-error`, no job-level `env` on verify).
# Mutations R1-R72 below prove each rule rejects what it should. `contents: write` and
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
ATTEST_JOBS = {"attest"}
ATTEST_WRITES = {"id-token", "attestations"}
ATTEST_USES = re.compile(r"^actions/attest-build-provenance@[0-9a-f]{40}$")
OS_FOR = {"x86_64-unknown-linux-gnu": "ubuntu-22.04", "aarch64-unknown-linux-gnu": "ubuntu-22.04-arm",
          "aarch64-apple-darwin": "macos-15", "x86_64-apple-darwin": "macos-15-intel"}
BUILD_CMD = ('cargo build --locked --profile dist --target "$TARGET" -p chela -p chela-tui')
# W15-W18: literal copies of the release.yml parts that carry a security check (chela#336).
# Compared as parsed YAML, so comments and quoting style may differ, nothing else.
PINS = yaml.safe_load(r"""
verify:
  name: verify tag
  runs-on: ubuntu-24.04
  timeout-minutes: 15
  permissions:
    contents: read
  outputs:
    tag: ${{ steps.meta.outputs.tag }}
    version: ${{ steps.meta.outputs.version }}
    sha: ${{ steps.meta.outputs.sha }}
  steps:
    - name: Validate the requested tag
      env:
        TAG: ${{ github.event_name == 'workflow_dispatch' && inputs.tag || github.ref_name }}
        REF: ${{ github.ref }}
      run: |
        if ! [[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
          echo "::error::'$TAG' is not a vX.Y.Z tag"
          exit 1
        fi
        if [[ "$REF" != "refs/tags/$TAG" ]]; then
          echo "::error::the run's ref is '$REF'; select the tag itself (--ref $TAG)"
          exit 1
        fi
    - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
      with:
        ref: ${{ github.ref }}
        fetch-depth: 0
        persist-credentials: false
    - name: Verify tag, branch and version
      id: meta
      env:
        TAG: ${{ github.ref_name }}
      run: |
        kind=$(git cat-file -t "refs/tags/$TAG")
        if [[ "$kind" != tag ]]; then
          echo "::error::$TAG is a $kind, not an annotated tag"
          exit 1
        fi
        sha=$(git rev-parse "$TAG^{commit}")
        # The attestation names GITHUB_SHA as the source digest; a tag moved since the
        # trigger would build a commit the provenance does not name.
        if [[ "$sha" != "$GITHUB_SHA" ]]; then
          echo "::error::$TAG now resolves to $sha but this run was triggered for $GITHUB_SHA"
          exit 1
        fi
        # Consistency check, not a boundary: this runs inside the tag's own workflow. The
        # boundary is who may create v* tags (repository tag ruleset) and the attestation.
        git fetch --no-tags origin main
        if ! git merge-base --is-ancestor "$sha" FETCH_HEAD; then
          echo "::error::$TAG ($sha) is not on main"
          exit 1
        fi
        version=$(awk '/^\[workspace\.package\]/ {f=1; next} /^\[/ {f=0} f && /^version[[:space:]]*=/ {gsub(/[" ]/, ""); sub(/^version=/, ""); print; exit}' Cargo.toml)
        if [[ "$version" != "${TAG#v}" ]]; then
          echo "::error::Cargo.toml version '$version' does not match $TAG"
          exit 1
        fi
        {
          echo "tag=$TAG"
          echo "version=$version"
          echo "sha=$sha"
        } >> "$GITHUB_OUTPUT"
attest_check:
  name: Check the artifacts and write SHA256SUMS
  run: |
    if [[ "$SHA" != "$GITHUB_SHA" ]]; then
      echo "::error::verified sha $SHA differs from the triggering sha $GITHUB_SHA"
      exit 1
    fi
    cd release
    want=(
      "chela-$VERSION-aarch64-apple-darwin.tar.gz"
      "chela-$VERSION-aarch64-unknown-linux-gnu.tar.gz"
      "chela-$VERSION-x86_64-apple-darwin.tar.gz"
      "chela-$VERSION-x86_64-unknown-linux-gnu.tar.gz"
    )
    for f in "${want[@]}"; do
      if [[ ! -f "$f" || ! -f "$f.sha256" ]]; then
        echo "::error::missing $f or its digest"
        exit 1
      fi
      sha256sum -c "$f.sha256"
    done
    if [[ $(find . -type f | wc -l) -ne $(( ${#want[@]} * 2 )) ]]; then
      echo "::error::unexpected files in the release set"
      find . -type f
      exit 1
    fi
    sha256sum "${want[@]}" > SHA256SUMS
    if [[ $(wc -l < SHA256SUMS) -ne 4 ]]; then
      echo "::error::SHA256SUMS must list exactly 4 tarballs"
      exit 1
    fi
    sha256sum -c SHA256SUMS
    rm -- *.sha256
build_checkout:
  uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
  with:
    ref: ${{ needs.verify.outputs.sha }}
    persist-credentials: false
build_upload:
  uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
  with:
    name: chela-dist-${{ matrix.target }}
    path: dist-out/*
    if-no-files-found: error
    retention-days: 30
attest_download:
  uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333
  with:
    pattern: chela-dist-*
    path: release
    merge-multiple: true
""")
# W19: the closed job graph.
JOB_NEEDS = {"verify": None, "build": "verify", "attest": ["verify", "build"]}
JOB_KEYS = {
    "verify": {"name", "runs-on", "timeout-minutes", "permissions", "outputs", "steps"},
    "build": {"name", "needs", "runs-on", "timeout-minutes", "permissions", "strategy", "env", "steps"},
    "attest": {"name", "needs", "runs-on", "timeout-minutes", "permissions", "env", "steps"},
}


def step_runs(job):
    return [str(s.get("run", "")) for s in (job.get("steps") or []) if isinstance(s, dict)]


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
    for need in ("verify", "build", "attest"):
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
        if jid == "build" and perms != {"contents": "read"}:
            f.append(f"W4: {where} must hold exactly contents: read, got {perms!r}")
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
    att = jobs.get("attest") or {}
    steps = [x for x in (att.get("steps") or []) if isinstance(x, dict)]
    if sum(1 for x in steps if ATTEST_USES.match(str(x.get("uses", "")))) != 5:
        f.append("W9: job attest must run actions/attest-build-provenance exactly 5 times (4 tarballs + SHA256SUMS)")
    if any(str(x.get("uses", "")).startswith("actions/checkout@") for x in steps):
        f.append("W9: job attest must not check out the repository")
    if re.search(r"\b(cargo|rustup|rustc|make|npm|pip)\b", "\n".join(step_runs(att))):
        f.append("W9: job attest must not run a compiler or package manager")
    # W11
    if isinstance(matrix, list):
        for e in matrix:
            if isinstance(e, dict) and OS_FOR.get(e.get("target")) != e.get("os"):
                f.append(f"W11: target {e.get('target')} runs on {e.get('os')}, want {OS_FOR.get(e.get('target'))}")
    # W12
    bsteps = [x for x in (build.get("steps") or []) if isinstance(x, dict)]
    prov = [i for i, x in enumerate(bsteps) if "ci/provision-toolchain.sh" in str(x.get("run", ""))]
    built = [i for i, x in enumerate(bsteps) if "cargo build" in str(x.get("run", ""))]
    if len(prov) != 1 or len(built) != 1 or prov[0] > built[0]:
        f.append("W12: build must provision the pinned toolchain (ci/provision-toolchain.sh) before one cargo build step")
    elif BUILD_CMD not in str(bsteps[built[0]].get("run", "")) or "--profile release" in str(bsteps[built[0]].get("run", "")):
        f.append(f"W12: the build step must run `{BUILD_CMD}`")
    # W13
    pack = "\n".join(step_runs(build))
    if 'name = f"chela-{version}-{target}"' not in pack or 'name + ".tar.gz"' not in pack:
        f.append("W13: the packaging step does not name tarballs chela-<version>-<target>.tar.gz")
    arun = "\n".join(step_runs(att))
    for t in sorted(TARGETS):
        if f'"chela-$VERSION-{t}.tar.gz"' not in arun:
            f.append(f"W13: attest does not expect chela-$VERSION-{t}.tar.gz")
    if "-ne 4" not in arun or '> SHA256SUMS' not in arun:
        f.append("W13: attest must write SHA256SUMS and require exactly 4 lines")
    # W14
    smoke = "\n".join(str(x.get("run", "")) for x in bsteps if x.get("name") == "Smoke test")
    if '"$bin/chela" --version' not in smoke or 'want="chela $VERSION+${SHA:0:7}"' not in smoke \
            or 'CHELA_BIN="$bin/chela" "$bin/chela-tui"' not in smoke:
        f.append("W14: the smoke test must check chela --version and run chela-tui with CHELA_BIN set to the built chela")
    # W15
    if jobs.get("verify") != PINS["verify"]:
        f.append("W15: job verify differs from the pinned copy (PINS.verify): its tag, ancestry and $GITHUB_SHA checks must stay exactly as reviewed")
    # W16
    araw = att.get("steps") if isinstance(att.get("steps"), list) else []
    braw = build.get("steps") if isinstance(build.get("steps"), list) else []
    named = [x for x in araw if isinstance(x, dict) and x.get("name") == PINS["attest_check"]["name"]]
    if len(araw) < 2 or araw[1] != PINS["attest_check"] or len(named) != 1:
        f.append("W16: attest's second step must be exactly PINS.attest_check (sha256sum -c of each digest and of SHA256SUMS), once")
    # W17
    if not braw or braw[0] != PINS["build_checkout"]:
        f.append("W17: build's first step must be exactly PINS.build_checkout (ref: the sha verify resolved)")
    # W18
    ups = [x for x in braw if not isinstance(x, dict) or str(x.get("uses", "")).startswith("actions/upload-artifact@")]
    if ups != [PINS["build_upload"]]:
        f.append("W18: build must upload once, exactly PINS.build_upload (one chela-dist-<target> artifact per target)")
    if not araw or araw[0] != PINS["attest_download"]:
        f.append("W18: attest's first step must be exactly PINS.attest_download (pattern chela-dist-*, merged)")
    # W19
    if set(jobs) != set(JOB_NEEDS):
        f.append(f"W19: the jobs are {sorted(map(str, jobs))}, want exactly {sorted(JOB_NEEDS)}")
    for jid, want in JOB_NEEDS.items():
        job = jobs.get(jid)
        if not isinstance(job, dict):
            continue
        if job.get("needs") != want:
            f.append(f"W19: job {jid} needs {job.get('needs')!r}, want {want!r}")
        if set(job) != JOB_KEYS[jid]:
            f.append(f"W19: job {jid} keys are {sorted(map(str, job))}, want exactly {sorted(JOB_KEYS[jid])}")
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
mutate("R16 attest job not attesting", "W9",
       lambda d: d["jobs"]["attest"]["steps"].remove(first_step(d, "attest", "actions/attest-build-provenance@")))
mutate("R17 goko mentioned", "W10", lambda d: None, lambda t: t + "\n# runs on goko\n")


def set_os(target, os_):
    def edit(d):
        for e in d["jobs"]["build"]["strategy"]["matrix"]["include"]:
            if e["target"] == target:
                e["os"] = os_
    return edit


def edit_step(job, name, fn):
    def edit(d):
        for x in d["jobs"][job]["steps"]:
            if x.get("name") == name:
                x["run"] = fn(x["run"])
                return
        raise SystemExit(f"RELEASE-WORKFLOW FAIL: fixture step {name!r} not found in {job}")
    return edit


mutate("R18 linux x86_64 on the newest image", "W11", set_os("x86_64-unknown-linux-gnu", "ubuntu-24.04"))
mutate("R19 linux arm64 on an x86 runner", "W11", set_os("aarch64-unknown-linux-gnu", "ubuntu-22.04"))
mutate("R20 apple arm64 on linux", "W11", set_os("aarch64-apple-darwin", "ubuntu-22.04"))
mutate("R21 intel mac on arm64 runner", "W11", set_os("x86_64-apple-darwin", "macos-15"))
mutate("R22 profile release", "W12", edit_step("build", "Build", lambda r: r.replace("--profile dist", "--profile release")))
mutate("R23 no --locked", "W12", edit_step("build", "Build", lambda r: r.replace("--locked ", "")))
mutate("R24 no chela-tui", "W12", edit_step("build", "Build", lambda r: r.replace(" -p chela-tui", "")))
mutate("R25 no --target", "W12", edit_step("build", "Build", lambda r: r.replace(' --target "$TARGET"', "")))
mutate("R26 toolchain step replaced", "W12", edit_step("build", "Provision toolchain", lambda r: "echo skip"))
mutate("R27 tarball renamed", "W13", edit_step("build", "Package", lambda r: r.replace('name = f"chela-{version}-{target}"', 'name = f"chela-{target}"')))
mutate("R28 attest expects another name", "W13",
       edit_step("attest", "Check the artifacts and write SHA256SUMS", lambda r: r.replace('"chela-$VERSION-x86_64-apple-darwin.tar.gz"', '"chela-x86_64-apple-darwin.tar.gz"')))
mutate("R29 SHA256SUMS size unchecked", "W13",
       edit_step("attest", "Check the artifacts and write SHA256SUMS", lambda r: r.replace("-ne 4", "-ne 0")))
mutate("R30 smoke without version check", "W14", edit_step("build", "Smoke test", lambda r: r.replace('"$bin/chela" --version', 'true')))
mutate("R31 smoke runs chela-tui bare", "W14", edit_step("build", "Smoke test", lambda r: r.replace('CHELA_BIN="$bin/chela" ', "")))
mutate("R32 build holds id-token", "W4", lambda d: d["jobs"]["build"]["permissions"].update({"id-token": "write"}))
mutate("R33 build holds attestations", "W4", lambda d: d["jobs"]["build"]["permissions"].update({"attestations": "write"}))
mutate("R34 attest job compiles", "W9", lambda d: d["jobs"]["attest"]["steps"].append({"run": "cargo build"}))
mutate("R35 attest job checks out", "W9",
       lambda d: d["jobs"]["attest"]["steps"].insert(0, {"uses": "actions/checkout@" + "a" * 40, "with": {"persist-credentials": False}}))
mutate("R36 attest lacks write perms", "W4", lambda d: d["jobs"]["attest"]["permissions"].pop("attestations"))
mutate("R37 verify job missing", "W9", lambda d: d["jobs"].pop("verify"))


# chela#336: each security check of verify, the build-to-attest handoff and the job graph.
def step_named(d, job, name):
    for x in d["jobs"][job]["steps"]:
        if x.get("name") == name:
            return x
    raise SystemExit(f"RELEASE-WORKFLOW FAIL: fixture step {name!r} not found in {job}")


def must_replace(old, new):
    def fn(r):
        if old not in r:
            raise SystemExit(f"RELEASE-WORKFLOW FAIL: fixture text {old!r} not found")
        return r.replace(old, new)
    return fn


META, VALIDATE, CHECK = "Verify tag, branch and version", "Validate the requested tag", "Check the artifacts and write SHA256SUMS"
ANNOTATED = 'if [[ "$kind" != tag ]]; then\n  echo "::error::$TAG is a $kind, not an annotated tag"\n  exit 1\nfi\n'
SHA_EQ = 'if [[ "$sha" != "$GITHUB_SHA" ]]; then\n  echo "::error::$TAG now resolves to $sha but this run was triggered for $GITHUB_SHA"\n  exit 1\nfi\n'
mutate("R38 annotated-tag check removed", "W15", edit_step("verify", META, must_replace(ANNOTATED, "")))
mutate("R39 annotated-tag check weakened", "W15", edit_step("verify", META, must_replace('"$kind" != tag', '"$kind" == blob')))
mutate("R40 $GITHUB_SHA comparison removed", "W15", edit_step("verify", META, must_replace(SHA_EQ, "")))
mutate("R41 $GITHUB_SHA comparison only warns", "W15",
       edit_step("verify", META, must_replace('triggered for $GITHUB_SHA"\n  exit 1', 'triggered for $GITHUB_SHA"\n  true')))
mutate("R42 main-ancestry check removed", "W15",
       edit_step("verify", META, must_replace('if ! git merge-base --is-ancestor "$sha" FETCH_HEAD; then', "if false; then")))
mutate("R43 ancestry of the commit against itself", "W15",
       edit_step("verify", META, must_replace('--is-ancestor "$sha" FETCH_HEAD', '--is-ancestor "$sha" "$sha"')))
mutate("R44 ancestry against the tag, not main", "W15",
       edit_step("verify", META, must_replace("git fetch --no-tags origin main", 'git fetch --no-tags origin "refs/tags/$TAG"')))
mutate("R45 run ref check removed", "W15", edit_step("verify", VALIDATE, must_replace('"$REF" != "refs/tags/$TAG"', "false")))
mutate("R46 verify step continues on error", "W15", lambda d: step_named(d, "verify", META).update({"continue-on-error": True}))
mutate("R47 verify step reads the dispatch input", "W15", lambda d: step_named(d, "verify", META)["env"].update(TAG="${{ inputs.tag }}"))
mutate("R48 verify output sha overwritten by a later step", "W15",
       lambda d: d["jobs"]["verify"]["steps"].append({"run": 'echo "sha=$GITHUB_SHA" >> "$GITHUB_OUTPUT"'}))
mutate("R49 verify output sha from github.sha", "W15", lambda d: d["jobs"]["verify"]["outputs"].update(sha="${{ github.sha }}"))
mutate("R50 verify checkout of the default branch", "W15", lambda d: first_step(d, "verify", "actions/checkout@")["with"].pop("ref"))
mutate("R51 per-tarball sha256sum -c removed", "W16", edit_step("attest", CHECK, must_replace('  sha256sum -c "$f.sha256"\n', "")))
mutate("R52 per-tarball sha256sum -c ignored", "W16",
       edit_step("attest", CHECK, must_replace('sha256sum -c "$f.sha256"', 'sha256sum -c "$f.sha256" || true')))
mutate("R53 SHA256SUMS self-check removed", "W16", edit_step("attest", CHECK, must_replace("sha256sum -c SHA256SUMS\n", "")))
mutate("R54 attest $SHA == $GITHUB_SHA removed", "W16", edit_step("attest", CHECK, must_replace('"$SHA" != "$GITHUB_SHA"', "false")))
mutate("R55 attest check continues on error", "W16", lambda d: step_named(d, "attest", CHECK).update({"continue-on-error": True}))
mutate("R56 attest check after the attestations", "W16",
       lambda d: d["jobs"]["attest"]["steps"].append(d["jobs"]["attest"]["steps"].pop(1)))
mutate("R57 a second step of the same name", "W16",
       lambda d: d["jobs"]["attest"]["steps"].insert(2, {"name": CHECK, "run": "true"}))
mutate("R58 build checks out main", "W17", lambda d: first_step(d, "build", "actions/checkout@")["with"].update(ref="main"))
mutate("R59 build checks out the moving ref", "W17", lambda d: first_step(d, "build", "actions/checkout@")["with"].update(ref="${{ github.ref }}"))
mutate("R60 build checkout without ref", "W17", lambda d: first_step(d, "build", "actions/checkout@")["with"].pop("ref"))
mutate("R61 build checks out another repository", "W17",
       lambda d: first_step(d, "build", "actions/checkout@")["with"].update(repository="someone/chela"))
mutate("R62 upload names collapsed", "W18", lambda d: first_step(d, "build", "actions/upload-artifact@")["with"].update(name="chela-dist"))
mutate("R63 upload overwrites", "W18", lambda d: first_step(d, "build", "actions/upload-artifact@")["with"].update(overwrite=True))
mutate("R64 a second upload in build", "W18",
       lambda d: d["jobs"]["build"]["steps"].append(copy.deepcopy(first_step(d, "build", "actions/upload-artifact@"))))
mutate("R65 attest downloads every artifact", "W18", lambda d: first_step(d, "attest", "actions/download-artifact@")["with"].update(pattern="*"))
mutate("R66 attest needs verify only", "W19", lambda d: d["jobs"]["attest"].update(needs="verify"))
mutate("R67 attest needs nothing", "W19", lambda d: d["jobs"]["attest"].pop("needs"))
mutate("R68 build needs nothing", "W19", lambda d: d["jobs"]["build"].pop("needs"))
mutate("R69 build runs always", "W19", lambda d: d["jobs"]["build"].update({"if": "always()"}))
mutate("R70 attest continues on error", "W19", lambda d: d["jobs"]["attest"].update({"continue-on-error": True}))
mutate("R71 extra job", "W19",
       lambda d: d["jobs"].update(extra={"runs-on": "ubuntu-24.04", "steps": [{"run": "true"}]}))
mutate("R72 verify job continues on error", "W19", lambda d: d["jobs"]["verify"].update({"continue-on-error": True}))
print("release workflow shape: ok (19 rules, 72 mutations red)")
PY
