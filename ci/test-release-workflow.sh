#!/usr/bin/env bash
# Shape guard for .github/workflows/release.yml (chela#272, chela#336).
#
# The release workflow builds the binaries users run, so it is held to a fixed shape.
#
# The gate is W0: release.yml must equal RELEASE_PIN, a literal copy of the whole file kept
# below. Equal means: the same YAML event stream (every key and scalar, in order, compared as
# written, so YAML 1.1 spellings such as `no`, `yes` or `0:15` that PyYAML would read as
# false, true or 900 are not equal to the pin's text) and the same data (so `'true'` is not
# `true`). Comments, quoting style and flow vs block style may differ, nothing else. The
# file is read by a strict loader that refuses duplicate keys, merge keys (`<<`), anchors,
# aliases, explicit tags and more than one document, and every byte must be printable ASCII
# or LF (no BOM, CR or tab). So any edit
# to release.yml, a weakening or not, fails here until the same edit is made to
# RELEASE_PIN, in review. Both files are guarded by ci-integrity-guard (`ci-change`). A
# Dependabot bump of a pinned action therefore also edits this file; that cost is accepted.
#
# W1-W19 are diagnostic rules over the same file. W0 alone already refuses everything they
# refuse; they stay because they name what is wrong (and they also hold RELEASE_PIN itself
# to the shape, so the pin cannot be edited into a weak file that still passes):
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
#   W15 the `verify` job equals the pin's (tag/ref checks, annotated tag, tag commit ==
#       $GITHUB_SHA, main ancestry, Cargo.toml version, env, ids and outputs).
#   W16 attest's second step equals the pin's "Check the artifacts and write SHA256SUMS"
#       (`sha256sum -c` of each build digest and of SHA256SUMS, $SHA == $GITHUB_SHA, file
#       count), and no other step has its name.
#   W17 build's first step equals the pin's checkout (`ref: ${{ needs.verify.outputs.sha }}`).
#   W18 build uploads once, equal to the pin's `chela-dist-${{ matrix.target }}` upload, and
#       attest's first step equals the pin's download (pattern chela-dist-*, merged).
#   W19 the job graph: the jobs are exactly verify, build and attest; `needs` is exactly
#       none / verify / [verify, build]; each job's own keys are exactly JOB_KEYS (so no
#       job-level `if:` or `continue-on-error`). Job level only: step keys, step order, env
#       values and the steps W15-W18 do not name are held by W0, not by W19.
# Mutations R1-R72 (one rule each, and W0 for every one that changes the YAML) and the
# review escapes E1-E62 (chela#517 review round 1: each must trip W0, the download ones W18
# too, the text ones for the named reason) prove the rules reject what they should.
# `contents: write` and `${{ }}` inside `run:` are also refused by
# scripts/workflow-ref-write-gate.sh and scripts/workflow-injection-gate.sh.
#
# Python runs isolated (`python3 -I`): neither the repo root nor the current directory is on
# the import path, so a json.py or yaml.py planted in the tree is never imported; the S1 row
# below re-runs this check from a tree with such modules planted, and with `.` on
# PYTHONPATH, and fails if any of them ran. Absolute PYTHONPATH entries are still honoured
# (put first, as `-P` would), so ci/test-gate-dependencies.sh can hide PyYAML with its shim;
# missing PyYAML fails closed (2). PyYAML on CI is the system python3-yaml that
# scripts/ci-provision.sh installs, which `-I` sees.
# Exit codes: 0 = clean, 1 = violation, 2 = could not check. Never a skip.
set -euo pipefail
cd "$(dirname "$0")/.."

# The check, read once and run twice: here, and from a tree with planted modules (S1).
# `read -d ''` returns 1 at the end of input, hence `|| true`.
PYBODY=
IFS= read -r -d '' PYBODY <<'END_OF_CHECK' || true
import copy, os, re, sys

# -I drops PYTHONPATH; put its absolute entries back (relative ones, such as `.`, would
# reach into the tree again and are dropped).
sys.path[:0] = [p for p in os.environ.get("PYTHONPATH", "").split(os.pathsep) if os.path.isabs(p)]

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
class Refused(Exception):
    pass


class StrictLoader(yaml.SafeLoader):
    """safe_load, but a duplicate key or a merge key is an error: PyYAML keeps the LAST of two
    equal keys and expands `<<`, so the text it accepts can mean something else to GitHub."""

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise Refused(f"merge key `<<` at line {key_node.start_mark.line + 1}")
            key = self.construct_object(key_node, deep=deep)
            if key in seen:
                raise Refused(f"duplicate key {key!r} at line {key_node.start_mark.line + 1}")
            seen.add(key)
        return super().construct_mapping(node, deep)


def strict_events(text):
    """The event stream as (kind, scalar text, line); refuses what the strict form excludes."""
    bad = [i for i, ch in enumerate(text) if not (ch == "\n" or " " <= ch <= "~")]
    if bad:
        line = text.count("\n", 0, bad[0]) + 1
        raise Refused(f"byte {text[bad[0]]!r} at line {line} is not printable ASCII or LF")
    out, docs = [], 0
    try:
        for e in yaml.parse(text, Loader=StrictLoader):
            where = f"line {e.start_mark.line + 1}"
            if isinstance(e, yaml.AliasEvent) or getattr(e, "anchor", None):
                raise Refused(f"anchor or alias at {where}")
            if getattr(e, "tag", None) is not None:
                raise Refused(f"explicit tag {e.tag} at {where}")
            if isinstance(e, yaml.DocumentStartEvent):
                docs += 1
                if docs > 1:
                    raise Refused(f"a second YAML document at {where}")
            out.append((type(e).__name__, getattr(e, "value", None), e.start_mark.line + 1))
    except yaml.YAMLError as err:
        raise Refused(f"does not parse ({err})")
    return out


def strict_load(text):
    events = strict_events(text)
    try:
        return yaml.load(text, Loader=StrictLoader), events
    except yaml.YAMLError as err:
        raise Refused(f"does not parse ({err})")


# W0: the whole of release.yml, copied in. Edit both files together, in review.
RELEASE_PIN = r"""name: release
# chela#272: release binaries for macOS and Linux, built and attested here, published by the
# owner (tools/release-publish.sh). This workflow never creates a release and never holds a
# write token: top-level `contents: read` (workflow-ref-write-gate Invariant 1). Only the
# `attest` job gets `id-token: write` and `attestations: write`; it compiles nothing and runs
# no third-party build code, so build-time code cannot mint an attestation. Signing is keyless
# (GitHub OIDC -> Sigstore), so the repo needs no secret.
# Triggers: a pushed `vX.Y.Z` tag, or workflow_dispatch to rebuild an existing tag. A
# dispatch must select that tag as its ref (`gh workflow run release.yml --ref vX.Y.Z -f
# tag=vX.Y.Z`); the verify job refuses any other combination, so the attestation always names
# `refs/tags/vX.Y.Z` as its source ref. Both paths run the same verify job.
# Every job names a literal GitHub-hosted runner: a release artifact must not come from the
# shared team build host, where sibling jobs share $HOME. ci/test-release-workflow.sh pins all
# of this (triggers, runners, permissions, SHA pins, no credentials, no cache).
on:
  push:
    tags:
      - 'v[0-9]+.[0-9]+.[0-9]+'
  workflow_dispatch:
    inputs:
      tag:
        description: 'Existing vX.Y.Z tag to rebuild (must also be the selected ref)'
        required: true
        type: string
permissions:
  contents: read
concurrency:
  group: release-${{ github.ref }}
  cancel-in-progress: false

jobs:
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
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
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

  build:
    name: build (${{ matrix.target }})
    needs: verify
    runs-on: ${{ matrix.os }}
    timeout-minutes: 90
    permissions:
      contents: read
    strategy:
      fail-fast: true
      matrix:
        # Every binary is built on a runner that can run it, so every one is smoke-tested.
        # macos-15-intel is the hosted Intel image; the Linux floor is the oldest hosted
        # Ubuntu (glibc 2.35).
        include:
          - target: x86_64-unknown-linux-gnu
            os: ubuntu-22.04
          - target: aarch64-unknown-linux-gnu
            os: ubuntu-22.04-arm
          - target: aarch64-apple-darwin
            os: macos-15
          - target: x86_64-apple-darwin
            os: macos-15-intel
    env:
      TARGET: ${{ matrix.target }}
      VERSION: ${{ needs.verify.outputs.version }}
      SHA: ${{ needs.verify.outputs.sha }}
      CARGO_TERM_COLOR: never
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          ref: ${{ needs.verify.outputs.sha }}
          persist-credentials: false
      # The toolchain pin is ci/rust-toolchain.version (chela#146); the script exports
      # RUSTUP_TOOLCHAIN for the steps below.
      - name: Provision toolchain
        run: bash ci/provision-toolchain.sh
      - name: Add target
        run: rustup target add "$TARGET"
      - name: Build
        run: |
          # Runner and cargo paths stay out of the binaries.
          export RUSTFLAGS="--remap-path-prefix=$HOME/.cargo=/cargo --remap-path-prefix=$GITHUB_WORKSPACE=/src"
          if [[ "$TARGET" == *-apple-darwin ]]; then
            export MACOSX_DEPLOYMENT_TARGET=12.0
          fi
          CHELA_BUILD_SHA="$SHA" cargo build --locked --profile dist --target "$TARGET" -p chela -p chela-tui
      # The binary must report exactly the version of the tag and commit it was built from.
      # chela-tui has no flag that exits 0 without a terminal: with no tty it execs
      # `$CHELA_BIN --interactive ...` (default `chela` from PATH). CHELA_BIN points it at the
      # chela just built, so `chela-tui --help` runs both binaries and exits 0 only if both work.
      - name: Smoke test
        run: |
          bin="$PWD/target/$TARGET/dist"
          want="chela $VERSION+${SHA:0:7}"
          got=$("$bin/chela" --version)
          if [[ "$got" != "$want" ]]; then
            echo "::error::chela --version printed '$got', expected '$want'"
            exit 1
          fi
          CHELA_BIN="$bin/chela" "$bin/chela-tui" --help < /dev/null > /dev/null
      - name: Package
        run: |
          mkdir dist-out
          python3 -I - <<'PY'
          import gzip, hashlib, io, os, subprocess, tarfile
          target, version, sha = os.environ["TARGET"], os.environ["VERSION"], os.environ["SHA"]
          name = f"chela-{version}-{target}"
          src = os.path.join("target", target, "dist")
          files = [
              (os.path.join(src, "chela"), "chela", 0o755),
              (os.path.join(src, "chela-tui"), "chela-tui", 0o755),
              ("LICENSE-MIT", "LICENSE-MIT", 0o644),
              ("LICENSE-APACHE", "LICENSE-APACHE", 0o644),
              ("NOTICE", "NOTICE", 0o644),
          ]
          # Fixed mtime (the commit time), owner and entry order: the same commit packs to the
          # same tarball layout.
          epoch = int(subprocess.check_output(["git", "log", "-1", "--format=%ct", sha], text=True))
          raw = io.BytesIO()
          with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
              for path, arc, mode in sorted(files, key=lambda f: f[1]):
                  info = tarfile.TarInfo(f"{name}/{arc}")
                  info.size = os.path.getsize(path)
                  info.mode, info.mtime = mode, epoch
                  info.uid = info.gid = 0
                  info.uname = info.gname = "root"
                  with open(path, "rb") as handle:
                      tar.addfile(info, handle)
          out = os.path.join("dist-out", name + ".tar.gz")
          with open(out, "wb") as handle:
              with gzip.GzipFile(filename="", mode="wb", fileobj=handle, mtime=epoch) as gz:
                  gz.write(raw.getvalue())
          # The digest the attest job must find again on the tarball it downloads.
          with open(out + ".sha256", "w") as handle:
              handle.write(hashlib.sha256(open(out, "rb").read()).hexdigest() + "  " + name + ".tar.gz\n")
          PY
          ls -l dist-out
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
        with:
          name: chela-dist-${{ matrix.target }}
          path: dist-out/*
          if-no-files-found: error
          retention-days: 30

  # The only job with id-token and attestations write. It runs no compiler and no checkout: it
  # downloads what `build` uploaded, checks it against the digests `build` computed, writes
  # SHA256SUMS and attests the four tarballs and SHA256SUMS.
  attest:
    name: checksums and attestations
    needs: [verify, build]
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    permissions:
      contents: read
      id-token: write
      attestations: write
    env:
      VERSION: ${{ needs.verify.outputs.version }}
      SHA: ${{ needs.verify.outputs.sha }}
    steps:
      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with:
          pattern: chela-dist-*
          path: release
          merge-multiple: true
      - name: Check the artifacts and write SHA256SUMS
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
      - name: Attest aarch64-apple-darwin
        id: attest-aarch64-apple-darwin
        uses: actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2
        with:
          subject-path: release/chela-${{ needs.verify.outputs.version }}-aarch64-apple-darwin.tar.gz
      - name: Attest aarch64-unknown-linux-gnu
        id: attest-aarch64-unknown-linux-gnu
        uses: actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2
        with:
          subject-path: release/chela-${{ needs.verify.outputs.version }}-aarch64-unknown-linux-gnu.tar.gz
      - name: Attest x86_64-apple-darwin
        id: attest-x86_64-apple-darwin
        uses: actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2
        with:
          subject-path: release/chela-${{ needs.verify.outputs.version }}-x86_64-apple-darwin.tar.gz
      - name: Attest x86_64-unknown-linux-gnu
        id: attest-x86_64-unknown-linux-gnu
        uses: actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2
        with:
          subject-path: release/chela-${{ needs.verify.outputs.version }}-x86_64-unknown-linux-gnu.tar.gz
      - name: Attest SHA256SUMS
        id: attest-sums
        uses: actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2
        with:
          subject-path: release/SHA256SUMS
      - name: Keep the Sigstore bundles
        env:
          B_AARCH64_DARWIN: ${{ steps.attest-aarch64-apple-darwin.outputs.bundle-path }}
          B_AARCH64_LINUX: ${{ steps.attest-aarch64-unknown-linux-gnu.outputs.bundle-path }}
          B_X86_DARWIN: ${{ steps.attest-x86_64-apple-darwin.outputs.bundle-path }}
          B_X86_LINUX: ${{ steps.attest-x86_64-unknown-linux-gnu.outputs.bundle-path }}
          B_SUMS: ${{ steps.attest-sums.outputs.bundle-path }}
        run: |
          cd release
          cp "$B_AARCH64_DARWIN" "chela-$VERSION-aarch64-apple-darwin.tar.gz.sigstore.json"
          cp "$B_AARCH64_LINUX" "chela-$VERSION-aarch64-unknown-linux-gnu.tar.gz.sigstore.json"
          cp "$B_X86_DARWIN" "chela-$VERSION-x86_64-apple-darwin.tar.gz.sigstore.json"
          cp "$B_X86_LINUX" "chela-$VERSION-x86_64-unknown-linux-gnu.tar.gz.sigstore.json"
          cp "$B_SUMS" SHA256SUMS.sigstore.json
          if [[ $(find . -type f | wc -l) -ne 10 ]]; then
            echo "::error::the release set must hold exactly 10 files"
            find . -type f
            exit 1
          fi
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
        with:
          name: chela-${{ needs.verify.outputs.version }}-release
          path: release/*
          if-no-files-found: error
          retention-days: 30
"""
try:
    PIN, PIN_EVENTS = strict_load(RELEASE_PIN)
except Refused as err:
    print(f"RELEASE-WORKFLOW FAIL: RELEASE_PIN itself is refused: {err}")
    sys.exit(1)
PIN_KEY = [x[:2] for x in PIN_EVENTS]
# W15-W18 name parts of the pin (single copy: they are read from RELEASE_PIN).
PINS = {
    "verify": PIN["jobs"]["verify"],
    "attest_check": PIN["jobs"]["attest"]["steps"][1],
    "build_checkout": PIN["jobs"]["build"]["steps"][0],
    "build_upload": [x for x in PIN["jobs"]["build"]["steps"] if str(x.get("uses", "")).startswith("actions/upload-artifact@")][0],
    "attest_download": PIN["jobs"]["attest"]["steps"][0],
}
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
    # W0 (data half; check_text adds the event stream and the strict read)
    if doc != PIN:
        f.append("W0: release.yml differs from RELEASE_PIN (the whole file is pinned; edit both in review)")
    if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict):
        return f + ["not a workflow mapping with jobs"]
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


def check_text(text):
    try:
        doc, events = strict_load(text)
    except Refused as err:
        return None, [f"W0: release.yml is refused by the strict reader: {err}"]
    f = []
    key = [x[:2] for x in events]
    if key != PIN_KEY:
        n = next((i for i, (x, y) in enumerate(zip(key, PIN_KEY)) if x != y), min(len(key), len(PIN_KEY)))
        line = events[n][2] if n < len(events) else "end"
        f.append(f"W0: release.yml differs from RELEASE_PIN at line {line} (event {n}: "
                 f"{key[n] if n < len(key) else None!r} vs pinned {PIN_KEY[n] if n < len(PIN_KEY) else None!r})")
    return doc, f + check(doc, text)


try:
    text = open(PATH, encoding="utf-8", errors="surrogateescape", newline="").read()
except OSError as e:
    print(f"RELEASE-WORKFLOW FAIL: {PATH} is missing or unreadable ({e})")
    sys.exit(1)

doc, bad = check_text(text)
if bad:
    print(f"RELEASE-WORKFLOW FAIL: {PATH} breaks {len(bad)} rule(s):")
    for b in bad:
        print("  - " + b)
    sys.exit(1)


# Mutation proofs: each edit must turn the check red and name the rule it is for; one that
# changes the YAML must also trip W0, the gate (pin=False only for comment-only edits).
def mutate(name, rule, edit, text_edit=None, pin=True):
    d = copy.deepcopy(doc)
    t = text
    edit(d)
    if text_edit:
        t = text_edit(t)
    found = check(d, t)
    for r in [rule] + (["W0"] if pin else []):
        if not any(x.startswith(r + ":") for x in found):
            print(f"RELEASE-WORKFLOW FAIL: mutation {name} did not trip {r} (got {found})")
            sys.exit(1)


def mutate_text(name, old, new, why="differs from RELEASE_PIN"):
    """A text edit of release.yml, read again from scratch: must trip W0 for the reason `why`
    (so each refusal of the strict reader has its own proof)."""
    if text.count(old) != 1:
        raise SystemExit(f"RELEASE-WORKFLOW FAIL: fixture text {old!r} found {text.count(old)} times, want 1")
    _, found = check_text(text.replace(old, new))
    if not any(x.startswith("W0:") and why in x for x in found):
        print(f"RELEASE-WORKFLOW FAIL: text mutation {name} did not trip W0 ({why}) (got {found})")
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
mutate("R11 secrets reference", "W5", lambda d: None, lambda t: t + "\n# token: ${{ secrets.RELEASE_TOKEN }}\n", pin=False)
mutate("R12 rust-cache", "W6",
       lambda d: d["jobs"]["build"]["steps"].append({"uses": "Swatinem/rust-cache@" + "a" * 40}))
mutate("R13 unpinned uses", "W7", lambda d: first_step(d, "build", "actions/upload-artifact@").update(uses="actions/upload-artifact@v4"))
mutate("R14 checkout keeps credentials", "W8", lambda d: first_step(d, "build", "actions/checkout@")["with"].pop("persist-credentials"))
mutate("R15 build target dropped", "W9", lambda d: d["jobs"]["build"]["strategy"]["matrix"]["include"].pop())
mutate("R16 attest job not attesting", "W9",
       lambda d: d["jobs"]["attest"]["steps"].remove(first_step(d, "attest", "actions/attest-build-provenance@")))
mutate("R17 goko mentioned", "W10", lambda d: None, lambda t: t + "\n# runs on goko\n", pin=False)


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


# chela#517 review escapes (r517a = A, r517b = B): every one passed R1-R72's rules and must
# now trip W0. Data edits first, then text edits read again by the strict reader.
def ins(job, at, step):
    def edit(d):
        steps = d["jobs"][job]["steps"]
        steps.insert(at if at >= 0 else len(steps) + at, step)
    return edit


def set_key(path, value):
    """path is a list of keys/indices from the document root; value None deletes the key."""
    def edit(d):
        cur = d
        for k in path[:-1]:
            cur = cur[k]
        if value is None:
            del cur[path[-1]]
        else:
            cur[path[-1]] = value
    return edit


def step_update(job, name, **kv):
    return lambda d: step_named(d, job, name).update({k.replace("_", "-"): v for k, v in kv.items()})


def attest_step(d, target):
    return step_named(d, "attest", f"Attest {target}")


def attest_upload(d):
    return first_step(d, "attest", "actions/upload-artifact@")


KEEP = "Keep the Sigstore bundles"
ON = True  # PyYAML reads the `on:` key as the YAML 1.1 boolean
E = [
    ("E1 A-I1/B-A4 step after the check swaps a tarball",
     ins("attest", 2, {"name": "refresh", "run": "curl -sSf https://example.invalid/x -o release/chela-$VERSION-x86_64-apple-darwin.tar.gz"})),
    ("E2 B-A5 step after the check rewrites SHA256SUMS", ins("attest", 2, {"run": "echo x > release/SHA256SUMS"})),
    ("E3 A-I1/B-A8 attest step if: false", lambda d: attest_step(d, "x86_64-apple-darwin").update({"if": "false"})),
    ("E4 A-I1/B-A9 attest step continue-on-error", lambda d: attest_step(d, "x86_64-apple-darwin").update({"continue-on-error": True})),
    ("E5 A-I1 bundle step if: false", step_update("attest", KEEP, **{"if": "false"})),
    ("E6 A-I1 subject-path of another target",
     lambda d: attest_step(d, "aarch64-unknown-linux-gnu")["with"].update({"subject-path": attest_step(d, "aarch64-apple-darwin")["with"]["subject-path"]})),
    ("E7 B-A6 subject-path release/*", lambda d: attest_step(d, "aarch64-apple-darwin")["with"].update({"subject-path": "release/*"})),
    ("E8 B-A7 attest-build-provenance at another sha", lambda d: attest_step(d, "aarch64-apple-darwin").update(uses="actions/attest-build-provenance@" + "b" * 40)),
    ("E9 A-I1 bundle step file count 11", edit_step("attest", KEEP, must_replace("-ne 10", "-ne 11"))),
    ("E10 A-I1 bundle step count check only warns", edit_step("attest", KEEP, must_replace("  exit 1\n", "  true\n"))),
    ("E11 A-I1 final upload renamed", lambda d: attest_upload(d)["with"].update(name="chela-dist-evil")),
    ("E12 A-I1 final upload path narrowed", lambda d: attest_upload(d)["with"].update(path="release/chela-*")),
    ("E13 A-I2 git checkout origin/main after the checkout", ins("build", 1, {"run": "git checkout origin/main"})),
    ("E14 B-B5 second checkout of main after the pinned one",
     ins("build", 1, {"uses": "actions/checkout@11d5960a326750d5838078e36cf38b85af677262", "with": {"ref": "main", "persist-credentials": False}})),
    ("E15 B-B6 git checkout FETCH_HEAD inside the build step",
     edit_step("build", "Build", lambda r: "git fetch origin main && git checkout FETCH_HEAD\n" + r)),
    ("E16 A-I2 cargo build || true", edit_step("build", "Build", must_replace("-p chela -p chela-tui", "-p chela -p chela-tui || true"))),
    ("E17 A-I2 smoke version compare disabled", edit_step("build", "Smoke test", must_replace('if [[ "$got" != "$want" ]]; then', "if false; then"))),
    ("E18 A-I2 smoke mismatch only warns", edit_step("build", "Smoke test", must_replace("  exit 1\n", "  true\n"))),
    ("E19 A-I2/B-B3 smoke test if: false", step_update("build", "Smoke test", **{"if": "false"})),
    ("E20 B-B2 smoke test continue-on-error", step_update("build", "Smoke test", continue_on_error=True)),
    ("E21 A-I2 package continue-on-error", step_update("build", "Package", continue_on_error=True)),
    ("E22 B-B4 build step continue-on-error", step_update("build", "Build", continue_on_error=True)),
    ("E23 A-I2 step before the upload appends to the tarball", ins("build", -1, {"run": "echo x >> dist-out/chela-$VERSION-$TARGET.tar.gz"})),
    ("E24 A-I2 provision toolchain if: false", step_update("build", "Provision toolchain", **{"if": "false"})),
    ("E25 A-I2 RUSTC_WRAPPER on the build step", step_update("build", "Build", env={"RUSTC_WRAPPER": "/tmp/w"})),
    ("E26 A-I2 RUSTFLAGS with an extra link-arg",
     edit_step("build", "Build", must_replace('--remap-path-prefix=$GITHUB_WORKSPACE=/src"', '--remap-path-prefix=$GITHUB_WORKSPACE=/src -C link-arg=/tmp/x.o"'))),
    ("E27 A-M1/B-A1 attest SHA from github.sha", set_key(["jobs", "attest", "env", "SHA"], "${{ github.sha }}")),
    ("E28 B-A2 attest SHA falls back to github.sha", set_key(["jobs", "attest", "env", "SHA"], "${{ needs.verify.outputs.sha || github.sha }}")),
    ("E29 A-M1 attest VERSION literal", set_key(["jobs", "attest", "env", "VERSION"], "9.9.9")),
    ("E30 B-A3 attest VERSION from the ref", set_key(["jobs", "attest", "env", "VERSION"], "${{ github.ref_name }}")),
    ("E31 A-M1/B-B1 build SHA from github.sha", set_key(["jobs", "build", "env", "SHA"], "${{ github.sha }}")),
    ("E32 A-M1 attest job env BASH_ENV", set_key(["jobs", "attest", "env", "BASH_ENV"], "/tmp/x")),
    ("E33 A-M1/B-T2 top-level env BASH_ENV", set_key(["env"], {"BASH_ENV": "/tmp/x"})),
    ("E34 A-M1 top-level env GITHUB_SHA", set_key(["env"], {"GITHUB_SHA": "deadbeef"})),
    ("E35 B-T3 top-level env SHA", set_key(["env"], {"SHA": "${{ github.sha }}"})),
    ("E36 A-M1/B-T1 top-level defaults without -e", set_key(["defaults"], {"run": {"shell": "bash {0}"}})),
    ("E37 A-M1/B-T4 cancel-in-progress", set_key(["concurrency", "cancel-in-progress"], True)),
    ("E38 B-T5 concurrency removed", set_key(["concurrency"], None)),
    ("E39 B-T6 run-name added", set_key(["run-name"], "release ${{ github.ref_name }}")),
    ("E40 A-M3/B-O1 push tags '*'", lambda d: on_of(d)["push"].update(tags=["*"])),
    ("E41 B-O2 dispatch tag not required", lambda d: on_of(d)["workflow_dispatch"]["inputs"]["tag"].update(required=False)),
    ("E42 B-O3 extra dispatch input", lambda d: on_of(d)["workflow_dispatch"]["inputs"].update(extra={"type": "string"})),
    ("E43 B-B7 fail-fast false", set_key(["jobs", "build", "strategy", "fail-fast"], False)),
    ("E44 B-L4/D18 download from another run (run-id)", lambda d: first_step(d, "attest", "actions/download-artifact@")["with"].update({"run-id": "1"})),
    ("E45 B-L4 download from another repository", lambda d: first_step(d, "attest", "actions/download-artifact@")["with"].update(repository="someone/chela")),
    ("E46 B-L4 download not merged", lambda d: first_step(d, "attest", "actions/download-artifact@")["with"].update({"merge-multiple": False})),
    ("E47 B-L4 download path changed", lambda d: first_step(d, "attest", "actions/download-artifact@")["with"].update(path=".")),
    ("E62 B-L4 download with a github-token", lambda d: first_step(d, "attest", "actions/download-artifact@")["with"].update({"github-token": "${{ github.token }}"})),
]
for name, edit in E:
    # The download escapes (B-L4, B's D18) must trip the W18 diagnostic as well as W0.
    mutate(name, "W18" if "B-L4" in name else "W0", edit)
assert ON is True

T = [
    ("E48 B-Y1 duplicate run: weak first", "      - name: Smoke test\n        run: |", '      - name: Smoke test\n        run: "true"\n        run: |', "duplicate key"),
    ("E49 B-Y2 duplicate jobs.verify, weak first", "jobs:\n  verify:\n", 'jobs:\n  verify:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: "true"\n  verify:\n', "duplicate key"),
    ("E50 B-Y3 merge key in the build checkout", "          ref: ${{ needs.verify.outputs.sha }}\n", "          <<: {ref: main}\n          ref: ${{ needs.verify.outputs.sha }}\n", "merge key"),
    ("E51 B-Y4 anchor on the build checkout", "        with:\n          ref: ${{ needs.verify.outputs.sha }}\n", "        with: &w\n          ref: ${{ needs.verify.outputs.sha }}\n", "anchor or alias"),
    ("E52 B-Y5 second YAML document", "      retention-days: 30\n\n  # The only job", "      retention-days: 30\n---\nname: x\n\n  # The only job", "second YAML document"),
    ("E53 B-Y6 BOM", "name: release\n# chela#272", "\ufeffname: release\n# chela#272", "not printable ASCII"),
    ("E54 B-Y7 CRLF", "name: release\n", "name: release\r\n", "not printable ASCII"),
    ("E55 B-Y8 tab in a pinned run block", "          sha256sum -c SHA256SUMS\n", "          sha256sum -c\tSHA256SUMS\n", "not printable ASCII"),
    ("E56 B-Y10 persist-credentials: no", "          ref: ${{ needs.verify.outputs.sha }}\n          persist-credentials: false\n",
     "          ref: ${{ needs.verify.outputs.sha }}\n          persist-credentials: no\n", "differs from RELEASE_PIN"),
    ("E57 B-Y11 merge-multiple: yes", "          merge-multiple: true\n", "          merge-multiple: yes\n", "differs from RELEASE_PIN"),
    ("E58 B-Y12 timeout-minutes: 0:15", "    timeout-minutes: 15\n    permissions:\n      contents: read\n    outputs:", "    timeout-minutes: 0:15\n    permissions:\n      contents: read\n    outputs:", "differs from RELEASE_PIN"),
    ("E59 B-Y13 On: key", "\non:\n", "\nOn:\n", "differs from RELEASE_PIN"),
    ("E60 explicit tag", "          merge-multiple: true\n", "          merge-multiple: !!bool true\n", "explicit tag"),
    ("E61 quoted 'true' for a boolean", "          merge-multiple: true\n", "          merge-multiple: 'true'\n", "differs from RELEASE_PIN"),
]
for name, old, new, why in T:
    mutate_text(name, old, new, why)
print(f"release workflow shape: ok (W0 + 19 rules; 72 rule mutations and {len(E) + len(T)} review escapes red)")
END_OF_CHECK

PY_ISOLATED=(python3 -I -)
"${PY_ISOLATED[@]}" <<<"$PYBODY"

# S1: nothing from the tree is imported. The same check again, from a scratch tree that holds
# release.yml and a module, named like each one this check imports, that leaves a marker if
# it runs; `.` is put on PYTHONPATH too. With plain `python3 -` the tree's yaml.py ran.
shadow=$(mktemp -d "${TMPDIR:-/tmp}/rw-shadow.XXXXXX")
trap 'rm -rf "$shadow"' EXIT
mkdir -p "$shadow/.github/workflows"
cp .github/workflows/release.yml "$shadow/.github/workflows/release.yml"
for mod in json yaml copy re os; do
  printf 'open(%s, "w").close()\n' "'$shadow/ran-$mod'" > "$shadow/$mod.py"
done
rc=0
(cd "$shadow" && PYTHONPATH=".${PYTHONPATH:+:$PYTHONPATH}" "${PY_ISOLATED[@]}" <<<"$PYBODY") > "$shadow/out" 2>&1 || rc=$?
ran=$(cd "$shadow" && ls ran-* 2>/dev/null || true)
if [ -n "$ran" ]; then
  echo "RELEASE-WORKFLOW FAIL: S1 a module planted in the tree was imported: $(tr '\n' ' ' <<<"$ran")"
  exit 1
fi
if [ "$rc" -ne 0 ]; then
  echo "RELEASE-WORKFLOW FAIL: S1 the check failed when run from the planted tree (rc $rc):"
  cat "$shadow/out"
  exit "$rc"
fi
echo "release workflow shape: S1 ok (modules planted in the tree and on a relative PYTHONPATH are not imported)"
