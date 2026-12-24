#!/usr/bin/env bash
# Self-test for scripts/ci-provision.sh (CI-HOSTED).
#
# Invariant: outside GitHub Actions the script changes nothing; on a self-hosted runner (goko)
# it only installs the toolchain pinned by ci/rust-toolchain.version and exports
# RUSTUP_TOOLCHAIN (fix round 2, review I3; chela#146); every other change is hosted-only; and
# it downloads nothing (bun went with the vendored gate-skill tests, B2-P0). sudo, apt-get,
# rustup, curl, df, docker, ... are stubs that log every call.
#   P1, P3 no-op: no GITHUB_ACTIONS, and the hosted marker outside Actions, each exit 0 and
#          invoke no tool.
#   P1b    a direct local run of ci/provision-toolchain.sh is a no-op.
#   P2     self-hosted runner: exactly the pinned toolchain install (`rustup toolchain install
#          <pin> --profile minimal -c rustfmt -c clippy`, never `rustup default`) and the
#          rustc version check; no sudo, apt, sysctl, curl, df, docker; RUSTUP_TOOLCHAIN is
#          exported through GITHUB_ENV so later steps use the pin (B2).
#   P2b    self-hosted runner with --system (bench.yml on goko): no tool at all.
#   P7     hosted end to end over stubs: the toolchain named by ci/rust-toolchain.version is
#          installed and RUSTUP_TOOLCHAIN exported, and nothing is downloaded, unpacked or
#          installed — no curl, no wget, no unzip, no $HOME/.bun (B2-P0).
#   P8     hosted: a rustc that does not report the pinned version fails the job before
#          anything is downloaded or exported (GITHUB_ENV stays empty).
#   P9     the pin itself: ci/rust-toolchain.version names an exact version (B3: a malformed
#          pin fails before installing; B4: no tracked path matches chela-deploy rule I9's
#          own pathspecs: **/.cargo, **/.cargo/**, **/rust-toolchain, **/rust-toolchain.toml).
#   P10    hosted --system (bench.yml): apt packages and sysctls only; no toolchain.
#   P11    an unknown argument is a usage error (exit 2) that changes nothing.
#   P12    hosted, full (fix round 1, the Bus-error link): `df -h /`, then the unused SDKs are
#          removed and docker images pruned, then `df -h /` again, and exactly
#          CARGO_PROFILE_{DEV,TEST}_DEBUG=line-tables-only reach GITHUB_ENV.
#   P12b/c a failing SDK removal fails the script; a failing docker prune is only a warning.
#   P15-17 scripts/ci-test.sh (the `cargo test` step): hosted = pinned nextest download + sha256
#          check + `nextest run --no-fail-fast` + `cargo test --doc`; a sha mismatch runs no cargo;
#          self-hosted/local = plain `cargo test --workspace --locked`.
#   P18    CI_TEST_PARTITION=K/N (ci.yml check-test parts): `--partition hash:K/N`, doctests in
#          part 1 only; a malformed or out-of-range value is refused before any call; unset or
#          local = unpartitioned.
#   P13    hosted, full, no GITHUB_ENV: refused before anything is removed.
#   P10 also checks that --system removes nothing and exports nothing.
#   P14    every workflow job that runs cargo has a provision step (scripts/ci-provision.sh or
#          ci/provision-toolchain.sh) before its first cargo step, over
#          .github/workflows/*.yml and *.yaml ($P14_WORKFLOWS overrides the globs for
#          fixtures). A structural reader in awk, not a YAML parser (this self-test runs
#          without PyYAML; ci/test-gate-dependencies.sh lists it as dependency-free), and it
#          fails closed: a shape it cannot classify is an ERR, and so is finding no cargo job.
#          Columns are measured (job keys, job-key, step-item and step-key columns), never
#          assumed. Refused: document markers, tabs, quoted or flow `jobs:`/steps/keys,
#          anchors, aliases, tags, job-level `uses:` and `defaults:`, unknown job or step keys,
#          multi-line plain or quoted run:/uses:/shell: values, an indentless steps: list.
#          A provision step is a run: alone (no uses:, if:, continue-on-error:, env:,
#          working-directory:; shell: absent or bash) whose ONE command line executes
#          `[bash ][./]scripts/ci-provision.sh` or `[bash ][./]ci/provision-toolchain.sh`
#          (comment lines skipped in a `|` block, not in a folded `>` one); an echo, a
#          comment, `|| true` or `--system` is not one (`--system` is neutral). A cargo step
#          names cargo in run:/shell:, has `${{` in run:, runs a repo file (a path token from
#          the repo root) whose non-comment lines name cargo, or uses an action other than
#          sha-pinned actions/checkout, upload-artifact, download-artifact or
#          attest-build-provenance. Script references are followed ONE level: this repo's
#          gate scripts list other scripts as data, so a transitive closure over path
#          tokens reaches cargo from jobs that never build (gate-rules-guard.yml); a nested
#          script that runs cargo is the residual gap.
#   F3-F27 P14 fixtures in a temp dir selected via P14_WORKFLOWS: F3/F5 cargo before provision
#          (list item, `|` block); F4/F26/F27 accepted shapes; bypasses that main's textual
#          check missed: F7 echo, F8 comment, F9 four-space job keys, F10 cargo through
#          scripts/ci-test.sh, F11 uses: (rust-cache, local action, tag ref), F12 no cargo
#          job, F13 --system, F14 if:/continue-on-error/|| true/env:/shell:/working-directory
#          on the provision step, F15 folded comment, F16 ${{ }} run:; unclassifiable
#          shapes F17-F25 (flow step, alias, quoted key, folded plain scalar, job uses:,
#          defaults:, quoted jobs:, indentless steps, second document).
#   P19/20 a failed `rustup toolchain install` (self-hosted and hosted) or a failed
#          `rustc --version` fails with an ::error:: line; nothing exported, no rustc after a
#          failed install, no cleanup (chela#164 b.2).
#   F6     .githooks/pre-commit reads ci/rust-toolchain.version as one exact-version line
#          (^[0-9]+\.[0-9]+\.[0-9]+$, trailing CR allowed): 1.98.1.4, 1.98.1., a second junk
#          line and an empty file are refused before cargo; 1.98.1 and a CRLF pin are
#          accepted and RUSTUP_TOOLCHAIN is exported to cargo.
# The rustc stub reports the version from RUSTUP_TOOLCHAIN (unless STUB_RUSTC overrides it),
# so deleting the export in ci/provision-toolchain.sh turns P2/P7/P12 red (chela#146 R1).
# Pure bash + coreutils over scratch dirs; no network, no sudo, no cargo.
set -euo pipefail
cd "$(dirname "$0")/.."
SCRIPT="$PWD/scripts/ci-provision.sh"
PIN_FILE="$PWD/ci/rust-toolchain.version"
CHAN=$(cat "$PIN_FILE" 2>/dev/null || true)
CHAN=${CHAN%$'\r'}
SCRATCH=$(mktemp -d)
trap 'rm -rf -- "${SCRATCH:?}"' EXIT
FAILS=0
CASES=0
fail() { echo "CI-PROVISION-TEST FAIL: $*"; FAILS=$((FAILS + 1)); }
pass() { echo "CI-PROVISION-TEST ok:   $*"; }

STUBS="$SCRATCH/stubs"
LOG="$SCRATCH/calls"
mkdir -p "$STUBS" "$SCRATCH/home"
for tool in sudo apt-get sysctl rustup unzip install df docker; do
  printf '#!/bin/sh\necho "%s $*" >> "%s"\n' "$tool" "$LOG" > "$STUBS/$tool"
done
# rustc logs the call with the RUSTUP_TOOLCHAIN it saw and reports that version, unless
# STUB_RUSTC (a broken rustc that ignores the env) overrides it; it exits with STUB_RUSTC_EXIT
# (default 0). curl and wget are logged stubs, so any download is seen.
printf '#!/bin/sh\necho "rustc $* RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN:-}" >> "%s"\nif [ -n "$STUB_RUSTC" ]; then echo "$STUB_RUSTC"; else echo "rustc ${RUSTUP_TOOLCHAIN:-unset} (stub)"; fi\nexit "${STUB_RUSTC_EXIT:-0}"\n' "$LOG" > "$STUBS/rustc"
for tool in curl wget; do
  printf '#!/bin/sh\necho "%s $*" >> "%s"\n' "$tool" "$LOG" > "$STUBS/$tool"
done
chmod +x "$STUBS"/*

# run <case> <expected-exit> NAME=value... [-- ARG...] — a bare environment, stubs first on PATH.
run() {
  local name=$1 want=$2 got=0
  shift 2
  CASES=$((CASES + 1))
  : > "$LOG"
  local vars=() args=()
  while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do vars+=("$1"); shift; done
  [ "$#" -gt 0 ] && shift && args=("$@")
  OUT=$(env -i PATH="$STUBS:/usr/bin:/bin" HOME="$SCRATCH/home" \
    ${vars[@]+"${vars[@]}"} bash "$SCRIPT" ${args[@]+"${args[@]}"} 2>&1) || got=$?
  if [ "$got" -ne "$want" ]; then
    fail "$name: exit $got, expected $want: $OUT"
    return 1
  fi
}

noop() { # noop <case> NAME=value...
  local name=$1
  shift
  if run "$name" 0 "$@"; then
    if [ -s "$LOG" ]; then fail "$name: a tool was invoked: $(cat "$LOG")"
    elif [ "$OUT" != "ci-provision: not a GitHub-hosted runner; nothing to provision" ]; then fail "$name: output: $OUT"
    else pass "$name: no-op, no tool invoked"; fi
  fi
}
noop P1-local
CASES=$((CASES + 1))
: > "$LOG"
if OUT=$(env -i PATH="$STUBS:/usr/bin:/bin" HOME="$SCRATCH/home" bash "$PWD/ci/provision-toolchain.sh" 2>&1) \
  && [ ! -s "$LOG" ] && [ "$OUT" = "provision-toolchain: not in GitHub Actions; nothing to provision" ]; then
  pass "P1b-provision-toolchain-local: no-op, no tool invoked"
else fail "P1b: local run touched a tool or printed '$OUT'"; fi
ENVF2="$SCRATCH/github-env-p2"
: > "$ENVF2"
if run P2-self-hosted-toolchain-only 0 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=self-hosted \
  RUNNER_NAME=goko-runner-chela GITHUB_ENV="$ENVF2"; then
  if [ "$(cat "$LOG")" != "rustup toolchain install $CHAN --profile minimal -c rustfmt -c clippy
rustc --version RUSTUP_TOOLCHAIN=$CHAN" ]; then fail "P2: calls were not exactly the toolchain install and check: $(cat "$LOG")"
  elif [ "$(cat "$ENVF2")" != "RUSTUP_TOOLCHAIN=$CHAN" ]; then fail "P2: GITHUB_ENV holds '$(cat "$ENVF2")', expected RUSTUP_TOOLCHAIN=$CHAN"
  else pass "P2-self-hosted-toolchain-only: pinned toolchain installed, RUSTUP_TOOLCHAIN exported, nothing else"; fi
fi
if run P2b-self-hosted-system 0 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=self-hosted -- --system; then
  if [ -s "$LOG" ]; then fail "P2b: a tool was invoked: $(cat "$LOG")"
  else pass "P2b-self-hosted-system: no tool invoked"; fi
fi
noop P3-marker-outside-actions RUNNER_ENVIRONMENT=github-hosted

# P7: hosted, full: the pinned toolchain, and no download of any kind (B2-P0 dropped bun).
CHANNEL=$CHAN
ENVF7="$SCRATCH/github-env-p7"
: > "$ENVF7"
if run P7-hosted-no-download 0 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted GITHUB_ENV="$ENVF7"; then
  if ! grep -qxF "rustup toolchain install $CHANNEL --profile minimal -c rustfmt -c clippy" "$LOG"; then
    fail "P7: the pinned toolchain $CHANNEL was not installed: $(cat "$LOG")"
  elif grep -q '^curl \|^wget \|^unzip \|^install ' "$LOG"; then fail "P7: something was downloaded or installed: $(cat "$LOG")"
  elif [ -e "$SCRATCH/home/.bun" ]; then fail "P7: \$HOME/.bun was created"
  elif grep -qi 'bun' <<<"$OUT"; then fail "P7: output mentions bun: $OUT"
  elif [ "$(cat "$ENVF7")" != "RUSTUP_TOOLCHAIN=$CHANNEL
CARGO_PROFILE_DEV_DEBUG=line-tables-only
CARGO_PROFILE_TEST_DEBUG=line-tables-only" ]; then fail "P7: GITHUB_ENV holds '$(cat "$ENVF7")'"
  else pass "P7-hosted-no-download: toolchain $CHANNEL installed, RUSTUP_TOOLCHAIN exported, nothing downloaded"; fi
fi

# P8: hosted, wrong rustc (a broken rustc that ignores RUSTUP_TOOLCHAIN).
ENVF8="$SCRATCH/github-env-p8"
: > "$ENVF8"
if run P8-hosted-wrong-rustc 1 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted \
  GITHUB_ENV="$ENVF8" STUB_RUSTC="rustc 1.100.1 (stub)"; then
  if [ -s "$ENVF8" ]; then fail "P8: GITHUB_ENV was written after a wrong rustc: $(cat "$ENVF8")"
  elif grep -qF "::error::rustc reports 'rustc 1.100.1 (stub)', expected $CHANNEL" <<<"$OUT"; then pass "P8-hosted-wrong-rustc: refused"
  else fail "P8: wrong message: $OUT"; fi
fi

# P19/P20 (chela#164 b.2): a failed `rustup toolchain install` or a failed `rustc --version`
# fails the script with a message, and RUSTUP_TOOLCHAIN is not exported. The rustc stub
# still prints the pinned version in P20, so only the exit status can catch it.
cp "$STUBS/rustup" "$SCRATCH/rustup.ok"
printf '#!/bin/sh\necho "rustup $*" >> "%s"\nexit 1\n' "$LOG" > "$STUBS/rustup"
for arm in self-hosted github-hosted; do
  ENVF19="$SCRATCH/github-env-p19-$arm"
  : > "$ENVF19"
  if run "P19-install-fails-$arm" 1 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=$arm GITHUB_ENV="$ENVF19"; then
    if [ -s "$ENVF19" ]; then fail "P19 $arm: GITHUB_ENV was written after a failed install: $(cat "$ENVF19")"
    elif grep -q '^rustc ' "$LOG"; then fail "P19 $arm: rustc ran after a failed install: $(cat "$LOG")"
    elif grep -q '^sudo rm \|^docker ' "$LOG"; then fail "P19 $arm: cleanup ran after a failed install: $(cat "$LOG")"
    elif grep -qxF "::error::rustup toolchain install $CHAN failed" <<<"$OUT"; then pass "P19-install-fails-$arm: a failed install fails the script, nothing exported"
    else fail "P19 $arm: wrong message: $OUT"; fi
  fi
done
cp "$SCRATCH/rustup.ok" "$STUBS/rustup"
chmod +x "$STUBS/rustup"
ENVF20="$SCRATCH/github-env-p20"
: > "$ENVF20"
if run P20-rustc-fails 1 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=self-hosted GITHUB_ENV="$ENVF20" STUB_RUSTC_EXIT=1; then
  if [ -s "$ENVF20" ]; then fail "P20: GITHUB_ENV was written after a failed rustc --version: $(cat "$ENVF20")"
  elif grep -qxF "::error::rustc --version failed under RUSTUP_TOOLCHAIN=$CHAN" <<<"$OUT"; then pass "P20-rustc-fails: a failing rustc --version fails the script even when it prints the pin"
  else fail "P20: wrong message: $OUT"; fi
fi

# P10: hosted --system.
ENVF="$SCRATCH/github-env"
: > "$ENVF"
if run P10-hosted-system 0 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted GITHUB_ENV="$ENVF" -- --system; then
  if ! grep -q '^sudo apt-get install .*bubblewrap.*python3-pytest' "$LOG" ||
    ! grep -qxF 'sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0' "$LOG"; then
    fail "P10: apt packages or sysctl missing: $(cat "$LOG")"
  elif grep -q '^rustup \|^rustc \|^curl \|^wget ' "$LOG"; then fail "P10: toolchain touched or a download made: $(cat "$LOG")"
  elif grep -q '^sudo rm \|^df \|^docker ' "$LOG" || [ -s "$ENVF" ]; then fail "P10: disk cleanup or export under --system: $(cat "$LOG") / $(cat "$ENVF")"
  else pass "P10-hosted-system: apt + sysctl only"; fi
fi

# P12/P13: the disk and debug-info step.
: > "$ENVF"
if run P12-hosted-disk-and-debuginfo 0 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted GITHUB_ENV="$ENVF"; then
  # The removals and the prune run concurrently: their order is free, but the first df must
  # precede all of them, the last df must follow all of them, and each runs exactly once.
  order=$( (grep -nE '^df -h /$|^sudo rm -rf |^docker image prune -af$' "$LOG" || true) | cut -d: -f2- | awk '/^df -h \/$/ {print "df"; next} {print "x"}' | tr '\n' '|')
  removed=$( (grep -E '^sudo rm -rf ' "$LOG" || true) | LC_ALL=C sort | tr '\n' '|')
  if [ "$order" != "df|x|x|x|x|x|df|" ]; then
    fail "P12: cleanup calls or their order: '$order'"
  elif [ "$removed" != "sudo rm -rf /opt/ghc|sudo rm -rf /opt/hostedtoolcache/CodeQL|sudo rm -rf /usr/local/lib/android|sudo rm -rf /usr/share/dotnet|" ]; then
    fail "P12: removed paths: '$removed'"
  elif ! grep -q '^docker image prune -af$' "$LOG"; then
    fail "P12: docker images not pruned"
  elif [ "$(cat "$ENVF")" != "RUSTUP_TOOLCHAIN=$CHANNEL
CARGO_PROFILE_DEV_DEBUG=line-tables-only
CARGO_PROFILE_TEST_DEBUG=line-tables-only" ]; then fail "P12: GITHUB_ENV holds '$(cat "$ENVF")'"
  else pass "P12-hosted-disk-and-debuginfo: df, SDKs removed, docker pruned, df; line-tables-only exported"; fi
fi
# P12b: a failing removal still fails the script (concurrent rm keeps the old failure
# behaviour); a failing docker prune stays a warning.
cp "$STUBS/sudo" "$SCRATCH/sudo.ok"
printf '#!/bin/sh\necho "sudo $*" >> "%s"\ncase "$*" in *android*) exit 1;; esac\n' "$LOG" > "$STUBS/sudo"
: > "$ENVF"
if run P12b-hosted-removal-fails 1 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted GITHUB_ENV="$ENVF"; then
  if grep -q '^::error::ci-provision: removing an unused SDK directory failed' <<<"$OUT" && ! grep -q 'line-tables-only' "$ENVF"; then
    pass "P12b-hosted-removal-fails: one failed rm fails the script before exporting debug-info"
  else fail "P12b: wrong message or env written: $OUT"; fi
fi
cp "$SCRATCH/sudo.ok" "$STUBS/sudo"
chmod +x "$STUBS/sudo"
printf '#!/bin/sh\necho "docker $*" >> "%s"\nexit 1\n' "$LOG" > "$STUBS/docker"
: > "$ENVF"
if run P12c-hosted-prune-fails 0 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted GITHUB_ENV="$ENVF"; then
  if grep -q '^::warning::docker image prune failed' <<<"$OUT" && grep -q 'line-tables-only' "$ENVF"; then
    pass "P12c-hosted-prune-fails: warning only, debug-info still exported"
  else fail "P12c: wrong output: $OUT"; fi
fi
printf '#!/bin/sh\necho "docker $*" >> "%s"\n' "$LOG" > "$STUBS/docker"
chmod +x "$STUBS/docker"
if run P13-hosted-no-github-env 1 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted; then
  if grep -q '^sudo rm \|^docker ' "$LOG"; then fail "P13: removed or pruned without GITHUB_ENV: $(cat "$LOG")"
  elif grep -q '^rustup ' "$LOG"; then fail "P13: installed a toolchain before refusing a missing GITHUB_ENV: $(cat "$LOG")"
  elif grep -q '^::error::GITHUB_ENV is unset' <<<"$OUT"; then pass "P13-hosted-no-github-env: refused before any install or removal"
  else fail "P13: wrong message: $OUT"; fi
fi


# P15-P17: scripts/ci-test.sh, the `cargo test` step. Stubs: cargo and sha256sum log their call;
# curl writes a real tarball holding a `cargo-nextest` member to the -o path.
CT="$PWD/scripts/ci-test.sh"
CTSTUBS="$SCRATCH/ct-stubs"
mkdir -p "$CTSTUBS" "$SCRATCH/ct-tar" "$SCRATCH/ct-tmp"
printf '#!/bin/sh\necho "cargo $*" >> "%s"\n' "$LOG" > "$CTSTUBS/cargo"
printf '#!/bin/sh\necho "sha256sum $* $(cat)" >> "%s"\nexit "${STUB_SHA_EXIT:-0}"\n' "$LOG" > "$CTSTUBS/sha256sum"
printf '#!/bin/sh\nwhile [ "$#" -gt 0 ]; do case "$1" in -o) out=$2; shift;; http*) url=$1;; esac; shift; done\necho "curl $url" >> "%s"\ncp "%s/n.tgz" "$out"\n' "$LOG" "$SCRATCH/ct-tar" > "$CTSTUBS/curl"
chmod +x "$CTSTUBS"/*
printf '#!/bin/sh\n' > "$SCRATCH/ct-tar/cargo-nextest"
tar -czf "$SCRATCH/ct-tar/n.tgz" -C "$SCRATCH/ct-tar" cargo-nextest
ct() { # ct <case> <want-exit> NAME=value...
  local name=$1 want=$2 got=0
  shift 2
  CASES=$((CASES + 1))
  : > "$LOG"
  OUT=$(env -i PATH="$CTSTUBS:/usr/bin:/bin" HOME="$SCRATCH/home" RUNNER_TEMP="$SCRATCH/ct-tmp" "$@" bash "$CT" 2>&1) || got=$?
  [ "$got" -eq "$want" ] || { fail "$name: exit $got, expected $want: $OUT"; return 1; }
}
PINVER=$(sed -n 's/^NEXTEST_VERSION=//p' "$CT")
PINSHA=$(sed -n 's/^NEXTEST_SHA256=//p' "$CT")
if ct P15-ci-test-hosted 0 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted; then
  want="curl https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-$PINVER/cargo-nextest-$PINVER-x86_64-unknown-linux-gnu.tar.gz
sha256sum -c - $PINSHA  cargo-nextest-$PINVER-x86_64-unknown-linux-gnu.tar.gz
cargo nextest --version
cargo nextest run --workspace --locked --no-fail-fast
cargo test --workspace --locked --doc"
  if ! [[ "$PINVER" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$PINSHA" =~ ^[0-9a-f]{64}$ ]]; then fail "P15: nextest pin is not an exact version plus a 64-hex sha256: '$PINVER' '$PINSHA'"
  elif [ "$(cat "$LOG")" != "$want" ]; then fail "P15: calls were: $(cat "$LOG")"
  else pass "P15-ci-test-hosted: pinned download, sha256 check, nextest run (no-fail-fast), doctests"; fi
fi
if ct P16-ci-test-sha-mismatch 1 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted STUB_SHA_EXIT=1; then
  if grep -q '^cargo ' "$LOG"; then fail "P16: ran cargo after a sha256 mismatch: $(cat "$LOG")"
  elif grep -q '^::error::cargo-nextest .*sha256 mismatch' <<<"$OUT"; then pass "P16-ci-test-sha-mismatch: refused before any cargo command"
  else fail "P16: wrong message: $OUT"; fi
fi
for arm in "self-hosted:GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=self-hosted" "local:CT_LOCAL=1"; do
  # shellcheck disable=SC2086
  if ct "P17-ci-test-${arm%%:*}" 0 ${arm#*:}; then
    if [ "$(cat "$LOG")" = "cargo test --workspace --locked" ]; then pass "P17-ci-test-${arm%%:*}: plain cargo test, no download"
    else fail "P17 ${arm%%:*}: calls were: $(cat "$LOG")"; fi
  fi
done

# P18 (chela#43): CI_TEST_PARTITION=K/N, one matrix entry of ci.yml `check-test` per K. Over K=1..N
# every nextest test runs once (`--partition hash:K/N`) and the doctests run once (part 1 only).
for k in 1 2 3; do
  if ct "P18-ci-test-part-$k" 0 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted CI_TEST_PARTITION="$k/3"; then
    want="curl https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-$PINVER/cargo-nextest-$PINVER-x86_64-unknown-linux-gnu.tar.gz
sha256sum -c - $PINSHA  cargo-nextest-$PINVER-x86_64-unknown-linux-gnu.tar.gz
cargo nextest --version
cargo nextest run --workspace --locked --no-fail-fast --partition hash:$k/3"
    [ "$k" -ne 1 ] || want="$want
cargo test --workspace --locked --doc"
    if [ "$(cat "$LOG")" != "$want" ]; then fail "P18 part $k/3: calls were: $(cat "$LOG")"
    elif [ "$k" -eq 1 ]; then pass "P18-ci-test-part-1: nextest --partition hash:1/3, then the doctests (exactly once over the parts)"
    else pass "P18-ci-test-part-$k: nextest --partition hash:$k/3, no doctests (part 1 runs them)"; fi
  fi
done
# A malformed or out-of-range part is refused before any download or cargo call: it must not
# silently run the whole suite in every part, nor none of it.
bad_ok=1
for bad in 0/3 4/3 1/0 3/2 a 1 1/ /3 01/3 1/03 -1/3 '1/3 ' ' 1/3' '1/3;true' '1/3/3' 1.5/3 1000/3 '$(id)/3'; do
  if ct "P18-ci-test-bad-part" 1 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted CI_TEST_PARTITION="$bad"; then
    if [ -s "$LOG" ]; then fail "P18 part '$bad': a tool was invoked before the refusal: $(cat "$LOG")"; bad_ok=0
    elif ! grep -q '^::error::CI_TEST_PARTITION=.* is not K/N with 1 <= K <= N' <<<"$OUT"; then fail "P18 part '$bad': wrong message: $OUT"; bad_ok=0; fi
  else bad_ok=0; fi
done
[ "$bad_ok" -eq 1 ] && pass "P18-ci-test-bad-part: 0/3 4/3 1/0 3/2 a 1 1/ /3 01/3 1/03 -1/3 '1/3 ' ' 1/3' 1/3;true 1/3/3 1.5/3 1000/3 and a command substitution are refused, exit 1, nothing invoked"
# Unset means unpartitioned (everything, once, plus the doctests); a local run ignores it.
if ct P18-ci-test-unpartitioned 0 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted CI_TEST_PARTITION=; then
  if grep -q -- '--partition' "$LOG" || ! grep -q '^cargo test --workspace --locked --doc$' "$LOG"; then fail "P18 empty CI_TEST_PARTITION: calls were: $(cat "$LOG")"
  else pass "P18-ci-test-unpartitioned: an empty CI_TEST_PARTITION runs the whole suite and the doctests"; fi
fi
if ct P18-ci-test-local-ignores 0 CT_LOCAL=1 CI_TEST_PARTITION=2/3; then
  if [ "$(cat "$LOG")" = "cargo test --workspace --locked" ]; then pass "P18-ci-test-local-ignores: a local run ignores CI_TEST_PARTITION (plain cargo test, no download)"
  else fail "P18 local: calls were: $(cat "$LOG")"; fi
fi

# P11: usage error.
if run P11-bad-arg 2 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted -- --bogus; then
  if [ -s "$LOG" ]; then fail "P11: a tool was invoked: $(cat "$LOG")"
  else pass "P11-bad-arg: usage error, nothing invoked"; fi
fi

# B3: malformed pins fail loudly before anything is installed (chela#146 R1 Low: more than one).
B3TREE="$SCRATCH/b3"
mkdir -p "$B3TREE/ci" "$B3TREE/scripts"
cp scripts/ci-provision.sh "$B3TREE/scripts/"
cp ci/provision-toolchain.sh "$B3TREE/ci/"
B3_ENV="$SCRATCH/github-env-b3"
for b3 in '1.98' 'v1.98.1' '' '1.98.1 extra' ' 1.98.1 '; do
  printf '%s\n' "$b3" > "$B3TREE/ci/rust-toolchain.version"
  : > "$B3_ENV"
  CASES=$((CASES + 1))
  : > "$LOG"
  B3_EC=0
  B3_OUT=$(env -i PATH="$STUBS:/usr/bin:/bin" HOME="$SCRATCH/home" \
    GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=self-hosted GITHUB_ENV="$B3_ENV" \
    bash "$B3TREE/scripts/ci-provision.sh" 2>&1) || B3_EC=$?
  if [ "$B3_EC" -ne 1 ]; then fail "B3[$b3]: exit $B3_EC, expected 1: $B3_OUT"
  elif grep -q '^rustup ' "$LOG"; then fail "B3[$b3]: installed a toolchain from a malformed pin: $(cat "$LOG")"
  elif [ -s "$B3_ENV" ]; then fail "B3[$b3]: exported RUSTUP_TOOLCHAIN from a malformed pin: $(cat "$B3_ENV")"
  elif grep -qF "ci/rust-toolchain.version does not pin an exact version (got '$b3')" <<<"$B3_OUT"; then
    pass "B3-malformed-pin[$b3]: refused before installing"
  else fail "B3[$b3]: wrong message: $B3_OUT"; fi
done
# A CRLF pin is accepted (Windows checkout): the CR is stripped before validation.
printf '1.98.1\r\n' > "$B3TREE/ci/rust-toolchain.version"
: > "$B3_ENV"
CASES=$((CASES + 1))
if env -i PATH="$STUBS:/usr/bin:/bin" HOME="$SCRATCH/home" \
  GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=self-hosted GITHUB_ENV="$B3_ENV" \
  bash "$B3TREE/scripts/ci-provision.sh" >/dev/null 2>&1 &&
  [ "$(cat "$B3_ENV")" = "RUSTUP_TOOLCHAIN=1.98.1" ]; then
  pass "B3-crlf-pin: CRLF pin accepted, RUSTUP_TOOLCHAIN=1.98.1 exported"
else fail "B3-crlf-pin: CRLF pin refused or exported '$(cat "$B3_ENV")'"; fi

# P9: the pin.
CASES=$((CASES + 1))
if [[ "$CHAN" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  pass "P9-pin: toolchain $CHAN is exact"
else fail "P9-pin: ci/rust-toolchain.version pin '$CHAN' is not exact"; fi

# I9's own pathspecs (chela-deploy:607-614): the tracked paths the containment rule refuses.
i9_tracked_config() {  # $1 = repository dir; prints the refused tracked paths, fails if git fails
  git -C "$1" ls-files -- ':(glob)**/.cargo' ':(glob)**/.cargo/**' \
    ':(glob)**/rust-toolchain' ':(glob)**/rust-toolchain.toml'
}

# B4: the tracked tree carries nothing chela-deploy's containment rule I9 refuses. I9 runs the
# same pathspecs and refuses a non-empty result (chela#146 R1: B4 uses I9's pathspecs, never a
# narrower glob; a failing git ls-files fails the check). Rustup's RUSTUP_TOOLCHAIN would win
# over a toolchain file, but I9 refuses the file itself, so a re-added one must fail here too.
CASES=$((CASES + 1))
if ! forbidden=$(i9_tracked_config "$PWD" 2>&1); then
  fail "B4-no-toolchain-file: git ls-files failed: $forbidden"
elif [ -n "$forbidden" ]; then
  fail "B4-no-toolchain-file: tracked path(s) refused by chela-deploy I9: $(printf '%s' "$forbidden" | tr '\n' ' ')"
else pass "B4-no-toolchain-file: no tracked .cargo, rust-toolchain or rust-toolchain.toml path (I9 pathspecs)"; fi

# B4-control: the same check on a scratch tree that DOES hold every shape I9 refuses must list
# all of them — so a narrowed glob (e.g. only .cargo/config*) or a broken extraction turns
# this red instead of letting a green B4 mean nothing (chela#146 R1).
CASES=$((CASES + 1))
B4CTRL="$SCRATCH/b4ctrl"
mkdir -p "$B4CTRL/.cargo" "$B4CTRL/sub/.cargo" "$B4CTRL/sub/deep"
: > "$B4CTRL/.cargo/audit.toml"
: > "$B4CTRL/sub/.cargo/config.toml"
: > "$B4CTRL/rust-toolchain.toml"
: > "$B4CTRL/sub/deep/rust-toolchain"
if ! git -C "$B4CTRL" init -q || ! git -C "$B4CTRL" add -f . >/dev/null 2>&1; then
  fail "B4-control: could not build the scratch repo"
else
  got=$(i9_tracked_config "$B4CTRL" 2>&1 | sort | tr '\n' ' ')
  want='.cargo/audit.toml rust-toolchain.toml sub/.cargo/config.toml sub/deep/rust-toolchain '
  if [ "$got" = "$want" ]; then
    pass "B4-control: I9 pathspecs list every refused shape (.cargo/audit.toml included)"
  else
    fail "B4-control: I9 pathspecs listed '$got', expected '$want'"
  fi
fi

# P14: every workflow job that runs cargo has a provision step before its first cargo step. A
# structural reader over the workflow glob, fail closed (chela#164 b.1; see the header for
# the rules). p14_scan prints one record per finding:
#   ERR <file>:<line>: <reason>   a shape it cannot classify (the whole check fails)
#   CARGO <file>:<job>            a job with at least one cargo-capable step
#   BAD <file>:<job>              a cargo-capable step comes before the job's provision step
read -r -d '' P14_AWK <<'AWK' || true
  function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
  function err(msg) { print "ERR " FILENAME ":" FNR ": " msg }
  function uncomment(v) { sub(/[ \t]+#.*$/, "", v); return trim(v) }
  # Names cargo, including .cargo/, cargo-nextest and $(cargo ...).
  function says_cargo(t) { return t ~ /(^|[^A-Za-z0-9_])cargo([^A-Za-z0-9_]|$)/ }
  function is_file(p) {
    if (!(p in isf)) isf[p] = (system("test -f '" p "'") == 0)
    return isf[p]
  }
  # A path token in a run: text that is a repository file whose own non-comment lines name
  # cargo: `bash scripts/x.sh` is judged by x.sh. One level, see the header.
  function names_cargo_file(t,    tok) {
    while (match(t, /[A-Za-z0-9_.\/-]*[A-Za-z0-9_]/)) {
      tok = substr(t, RSTART, RLENGTH); t = substr(t, RSTART + RLENGTH)
      if (tok !~ /\// && tok !~ /\.(sh|bash|py|pl|rb)$/) continue
      sub(/^\/+/, "", tok); sub(/^(\.\/)+/, "", tok)
      if (tok != "" && is_file(ROOT "/" tok) && file_cargo(ROOT "/" tok)) return 1
    }
    return 0
  }
  function file_cargo(p,    line) {
    if (p in fc) return fc[p]
    fc[p] = 0
    while ((getline line < p) > 0) if (line !~ /^[ \t]*#/ && says_cargo(line)) { fc[p] = 1; break }
    close(p)
    return fc[p]
  }
  # The only actions that may come before provisioning: none of them runs cargo.
  function allowed_uses(u) {
    return u ~ /^actions\/(checkout|upload-artifact|download-artifact|attest-build-provenance)@[0-9a-f]+$/
  }
  function finish_step(    n, i, cmd, cnt, lines, l) {
    if (!instep) return
    instep = 0
    if (!s_has_run && !s_has_uses) { err("step at line " s_line " has neither run: nor uses:"); return }
    # A provision step: run: alone (no uses:, if:, continue-on-error:, env:,
    # working-directory:; shell: absent or bash) whose one command line executes the script.
    if (s_has_run && !s_has_uses && !s_if && !s_coe && !s_env && !s_wd && (s_shell == "" || s_shell == "bash")) {
      n = split(s_run, lines, "\n"); cnt = 0; cmd = ""
      for (i = 1; i <= n; i++) {
        l = trim(lines[i])
        if (l == "" || (s_kind == "literal" && l ~ /^#/)) continue
        cnt++; cmd = l
      }
      if (cnt == 1 && cmd ~ /^(bash[ \t]+)?(\.\/)?(scripts\/ci-provision\.sh|ci\/provision-toolchain\.sh)$/) { prov = 1; return }
      # `scripts/ci-provision.sh --system` (bench.yml) installs apt packages only: it neither
      # provisions the toolchain nor runs cargo.
      if (cnt == 1 && cmd ~ /^(bash[ \t]+)?(\.\/)?scripts\/ci-provision\.sh[ \t]+--system$/) return
    }
    if ((s_has_uses && !allowed_uses(s_uses)) ||
        (s_has_run && (says_cargo(s_run) || says_cargo(s_shell) || index(s_run, "${{") || names_cargo_file(s_run)))) {
      cargojob = 1
      if (!prov) bad = 1
    }
  }
  function finish_job() {
    finish_step()
    if (job != "") { if (cargojob) print "CARGO " wf ":" job; if (bad) print "BAD " wf ":" job }
    job = ""; insteps = 0
  }
  function step_key(k, v,    vv) {
    if (k in skeys) { err("duplicate step key " k); return }
    skeys[k] = 1; curkey = k
    if (k !~ /^(id|if|name|uses|run|working-directory|shell|with|env|continue-on-error|timeout-minutes)$/) { err("unknown step key " k); return }
    vv = trim(v)
    if (vv ~ /^[&*!{\[]/) { err("anchor, alias, tag or flow value for " k); return }
    if (k == "run") {
      s_has_run = 1
      if (vv ~ /^[|>][-+0-9]*[ \t]*(#.*)?$/) { s_kind = (vv ~ /^\|/) ? "literal" : "folded"; return }
      vv = uncomment(vv)
      if (vv ~ /^"[^"\\]*"$/ || vv ~ /^'[^']*'$/) vv = substr(vv, 2, length(vv) - 2)
      else if (vv ~ /^["']/) { err("quoted run: value this reader cannot unquote"); return }
      if (vv == "") { err("run: with no value on its line"); return }
      s_kind = "inline"; s_run = vv
    } else if (k == "uses") { s_has_uses = 1; vv = uncomment(vv); gsub(/^["']|["']$/, "", vv); s_uses = vv
    } else if (k == "shell") { vv = uncomment(vv); gsub(/^["']|["']$/, "", vv); s_shell = vv
    } else if (k == "if") s_if = 1
    else if (k == "continue-on-error") s_coe = 1
    else if (k == "env") s_env = 1
    else if (k == "working-directory") s_wd = 1
  }
  function new_step() {
    finish_step()
    instep = 1; s_line = FNR; s_has_run = 0; s_has_uses = 0; s_run = ""; s_kind = ""; s_uses = ""
    s_shell = ""; s_if = 0; s_coe = 0; s_env = 0; s_wd = 0; curkey = ""
    split("", skeys)
  }
  FNR == 1 {
    if (NR > 1) { finish_job(); if (!seenjobs) print "ERR " wf ": no top-level jobs: key" }
    wf = FILENAME; injobs = 0; seenjobs = 0; J = -1; job = ""
  }
  {
    line = $0; sub(/\r$/, "", line)
    if (line ~ /^(---|\.\.\.)([ \t]|$)/) { err("YAML document marker"); next }
    if (line ~ /^ *\t/) { if (injobs) err("tab in indentation"); next }
    match(line, /^ */); ind = RLENGTH
    # The content of a run: block scalar is every blank line and every line deeper than the
    # step keys.
    if (injobs && instep && curkey == "run" && s_kind != "inline") {
      if (trim(line) == "" || ind > C) { s_run = s_run "\n" line; next }
    }
    if (trim(line) == "" || line ~ /^[ \t]*#/) next
    if (ind == 0) {
      if (injobs) { finish_job(); injobs = 0 }
      if (line ~ /^["']?jobs["']?[ \t]*:/) {
        if (seenjobs) { err("duplicate jobs: key"); next }
        if (line !~ /^jobs:[ \t]*(#.*)?$/) { err("jobs: is not a plain key with a block value"); next }
        seenjobs = 1; injobs = 1; J = -1
      }
      next
    }
    if (!injobs) next
    # Indentation is measured, not assumed: the first line under jobs: sets the job-key
    # column, the first line under a job its key column, the first line under steps: the
    # item column, and the first key after `- ` the step-key column.
    if (J == -1) J = ind
    if (ind < J) { err("line indented less than the job keys"); next }
    if (ind == J) {
      finish_job()
      if (line !~ /^ *[A-Za-z0-9_-]+:[ \t]*(#.*)?$/) { err("job key is not a plain key with a block value"); next }
      job = trim(line); sub(/:.*/, "", job); K = -1; prov = 0; bad = 0; cargojob = 0; insteps = 0
      next
    }
    if (K == -1) K = ind
    if (ind < K) { err("line between the job and job-key columns"); next }
    if (ind == K) {
      finish_step(); insteps = 0
      if (line !~ /^ *[A-Za-z][A-Za-z0-9_-]*:/) { err("job key is not a plain key"); next }
      k = trim(line); v = k; sub(/:.*/, "", k); sub(/^[^:]*:/, "", v)
      if (k !~ /^(name|permissions|needs|if|runs-on|environment|concurrency|outputs|env|steps|timeout-minutes|strategy|continue-on-error|container|services)$/) { err("job key " k " is unknown or unclassifiable"); next }
      if (k == "steps") {
        if (uncomment(v) != "") { err("steps: is not a block sequence"); next }
        insteps = 1; S = -1; C = -1
      }
      next
    }
    if (!insteps) next
    if (S == -1) S = ind
    if (ind < S) { err("line between the job-key and step-item columns"); next }
    if (ind == S) {
      if (line !~ /^ *-[ ]+[A-Za-z][A-Za-z0-9_-]*:([ \t]|$)/) { err("step is not a block mapping opened by `- key:`"); next }
      new_step()
      rest = line; sub(/^ *-[ ]+/, "", rest); C = length(line) - length(rest)
      k = rest; sub(/:.*/, "", k); v = rest; sub(/^[^:]*:/, "", v)
      step_key(k, v)
      next
    }
    if (ind < C) { err("line between the step-item and step-key columns"); next }
    if (ind == C) {
      if (line !~ /^ *[A-Za-z][A-Za-z0-9_-]*:([ \t]|$)/) { err("step key is not a plain key"); next }
      rest = trim(line); k = rest; sub(/:.*/, "", k); v = rest; sub(/^[^:]*:/, "", v)
      step_key(k, v)
      next
    }
    # Deeper than the step keys: the value of the current key goes on.
    if (curkey == "run" || curkey == "uses" || curkey == "shell") err("multi-line plain or quoted " curkey ": value")
  }
  END { finish_job(); if (NR > 0 && !seenjobs) print "ERR " wf ": no top-level jobs: key" }
AWK
p14_scan() { awk -v ROOT="$PWD" "$P14_AWK" "$@"; }
# p14_check [globs]: prints the findings; 0 only when every file is classified, no job is BAD
# and at least one job runs cargo. Default $P14_WORKFLOWS, then the workflow dir's .yml/.yaml.
p14_check() {
  local globs=${1:-${P14_WORKFLOWS:-.github/workflows/*.yml .github/workflows/*.yaml}} files=() f out
  case "$PWD" in *"'"*) echo "ERR the repository path holds a single quote"; return 1 ;; esac
  # shellcheck disable=SC2086 # the globs are split and expanded on purpose
  for f in $globs; do [ -f "$f" ] && files+=("$f"); done
  if [ "${#files[@]}" -eq 0 ]; then echo "ERR no workflow file matches $globs"; return 1; fi
  if ! out=$(p14_scan "${files[@]}"); then printf '%s\n' "$out"; echo "ERR awk failed"; return 1; fi
  [ -z "$out" ] || printf '%s\n' "$out"
  if grep -q '^ERR \|^BAD ' <<<"$out"; then return 1; fi
  if ! grep -q '^CARGO ' <<<"$out"; then echo "ERR no job that runs cargo was found"; return 1; fi
}
CASES=$((CASES + 1))
if ! p14_out=$(p14_check); then
  fail "P14-workflow-provision: $(tr '\n' ' ' <<<"$p14_out")"
elif ! grep -qxF 'CARGO .github/workflows/ci.yml:check-gates' <<<"$p14_out" ||
  ! grep -qxF 'CARGO .github/workflows/ci.yml:check-test' <<<"$p14_out"; then
  fail "P14-workflow-provision: ci.yml check-gates/check-test not seen as cargo jobs: $(tr '\n' ' ' <<<"$p14_out")"
else pass "P14-workflow-provision: every workflow job that runs cargo provisions the toolchain first ($(grep -c '^CARGO ' <<<"$p14_out") cargo jobs)"; fi

# P14 fixtures (F3-F5, F7-F27): P14_WORKFLOWS points the same check at a synthetic workflow.
# p14_fx <id> <want> <description> < workflow; want = ok, err, nocargo, or the space-separated
# jobs that must be reported BAD (and nothing else may fail the check).
P14TREE="$SCRATCH/p14"
p14_fx() {
  local id=$1 want=$2 desc=$3 out rc=0 j miss=""
  mkdir -p "$P14TREE/$id"
  cat > "$P14TREE/$id/workflow.yml"
  CASES=$((CASES + 1))
  out=$(P14_WORKFLOWS="$P14TREE/$id/*.yml" p14_check) || rc=$?
  case "$want" in
    ok) if [ "$rc" -eq 0 ]; then pass "P14-$id: $desc"; else fail "P14-$id: expected ok: $(tr '\n' ' ' <<<"$out")"; fi ;;
    err) if [ "$rc" -ne 0 ] && grep -q '^ERR ' <<<"$out" && ! grep -q '^ERR no job that runs cargo' <<<"$out"; then pass "P14-$id: $desc"
         else fail "P14-$id: expected an unclassifiable-shape ERR: $(tr '\n' ' ' <<<"$out")"; fi ;;
    nocargo) if [ "$rc" -ne 0 ] && grep -qx 'ERR no job that runs cargo was found' <<<"$out"; then pass "P14-$id: $desc"
             else fail "P14-$id: expected 'no job that runs cargo': $(tr '\n' ' ' <<<"$out")"; fi ;;
    *) for j in $want; do grep -qxF "BAD $P14TREE/$id/workflow.yml:$j" <<<"$out" || miss="$miss $j"; done
       if [ "$rc" -eq 0 ] || [ -n "$miss" ]; then fail "P14-$id: job(s)${miss:- ?} not reported BAD: $(tr '\n' ' ' <<<"$out")"
       elif grep -q '^ERR ' <<<"$out"; then fail "P14-$id: an ERR instead of a clean BAD: $(tr '\n' ' ' <<<"$out")"
       elif [ "$(grep -c '^BAD ' <<<"$out")" -ne "$(wc -w <<<"$want")" ]; then fail "P14-$id: other jobs reported BAD: $(tr '\n' ' ' <<<"$out")"
       else pass "P14-$id: $desc"; fi ;;
  esac
}
p14_fx F3 f3build 'a list-item cargo step before provision reports the job' <<'YAML'
name: p14-f3
on: [push]
jobs:
  f3build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo build
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx F4 ok 'provision first then list-item cargo is ok' <<'YAML'
name: p14-f4
on: [push]
jobs:
  f4build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
      - run: bash ci/provision-toolchain.sh
      - run: cargo build
YAML
p14_fx F5 f5block 'cargo inside a list-item run: | block before provision reports the job' <<'YAML'
name: p14-f5
on: [push]
jobs:
  f5block:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
      - run: |
          cargo build
          echo later
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx F7 f7echo 'an echo naming ci/provision-toolchain.sh is not a provision step' <<'YAML'
on: [push]
jobs:
  f7echo:
    runs-on: ubuntu-latest
    steps:
      - run: echo bash ci/provision-toolchain.sh
      - run: cargo build
YAML
p14_fx F8 f8comment 'a shell comment naming the provision script is not a provision step' <<'YAML'
on: [push]
jobs:
  f8comment:
    runs-on: ubuntu-latest
    steps:
      - run: |
          # bash ci/provision-toolchain.sh
          true
      - run: cargo build
YAML
p14_fx F9 f9wide 'four-space job keys are measured, not skipped: cargo before provision is reported' <<'YAML'
on: [push]
jobs:
    f9wide:
        runs-on: ubuntu-latest
        steps:
            -   run: cargo build
            -   run: bash ci/provision-toolchain.sh
YAML
p14_fx F10 f10script 'cargo run through a repository script (scripts/ci-test.sh) before provision is reported' <<'YAML'
on: [push]
jobs:
  f10script:
    runs-on: ubuntu-latest
    steps:
      - name: tests
        run: bash scripts/ci-test.sh
      - run: bash scripts/ci-provision.sh
YAML
p14_fx F11 'f11cache f11local f11tag' 'a uses: other than checkout/artifact/attest before provision is reported (rust-cache, a local action, a tag ref)' <<'YAML'
on: [push]
jobs:
  f11cache:
    runs-on: ubuntu-latest
    steps:
      - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0
      - run: bash ci/provision-toolchain.sh
  f11local:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/actions/build
      - run: bash ci/provision-toolchain.sh
  f11tag:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx F12 nocargo 'workflows with no cargo job at all fail the check (it must have seen one)' <<'YAML'
on: [push]
jobs:
  f12lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262
      - run: echo nothing to build
YAML
p14_fx F13 f13system '`scripts/ci-provision.sh --system` does not provision the toolchain' <<'YAML'
on: [push]
jobs:
  f13system:
    runs-on: ubuntu-latest
    steps:
      - run: bash scripts/ci-provision.sh --system
      - run: cargo build
YAML
p14_fx F14 'f14if f14coe f14true f14env f14shell f14wd' 'a provision step that is conditional, tolerated, env-changed, not run by bash or moved does not count' <<'YAML'
on: [push]
jobs:
  f14if:
    runs-on: ubuntu-latest
    steps:
      - if: false
        run: bash ci/provision-toolchain.sh
      - run: cargo build
  f14coe:
    runs-on: ubuntu-latest
    steps:
      - run: bash ci/provision-toolchain.sh
        continue-on-error: true
      - run: cargo build
  f14true:
    runs-on: ubuntu-latest
    steps:
      - run: bash ci/provision-toolchain.sh || true
      - run: cargo build
  f14env:
    runs-on: ubuntu-latest
    steps:
      - run: bash ci/provision-toolchain.sh
        env:
          GITHUB_ACTIONS: "false"
      - run: cargo build
  f14shell:
    runs-on: ubuntu-latest
    steps:
      - shell: cat {0}
        run: bash ci/provision-toolchain.sh
      - run: cargo build
  f14wd:
    runs-on: ubuntu-latest
    steps:
      - working-directory: /tmp
        run: bash ci/provision-toolchain.sh
      - run: cargo build
YAML
p14_fx F15 f15folded 'a folded run: > block folds a comment line into the command: not a provision step' <<'YAML'
on: [push]
jobs:
  f15folded:
    runs-on: ubuntu-latest
    steps:
      - run: >
          # skip
          bash ci/provision-toolchain.sh
      - run: cargo build
YAML
p14_fx F16 f16expr 'a run: built from a ${{ }} expression before provision is reported (it can expand to cargo)' <<'YAML'
on: [push]
jobs:
  f16expr:
    runs-on: ubuntu-latest
    steps:
      - run: ${{ matrix.cmd }}
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx F17 err 'a flow-mapping step is refused as unclassifiable' <<'YAML'
on: [push]
jobs:
  f17:
    runs-on: ubuntu-latest
    steps:
      - {run: cargo build}
      - run: bash ci/provision-toolchain.sh
      - run: cargo build
YAML
p14_fx F18 err 'an alias step is refused as unclassifiable' <<'YAML'
on: [push]
jobs:
  f18:
    runs-on: ubuntu-latest
    steps:
      - *build
      - run: bash ci/provision-toolchain.sh
      - run: cargo build
YAML
p14_fx F19 err 'a quoted step key is refused as unclassifiable' <<'YAML'
on: [push]
jobs:
  f19:
    runs-on: ubuntu-latest
    steps:
      - "run": cargo build
      - run: bash ci/provision-toolchain.sh
      - run: cargo build
YAML
p14_fx F20 err 'a run: plain scalar continued on the next line is refused (it folds)' <<'YAML'
on: [push]
jobs:
  f20:
    runs-on: ubuntu-latest
    steps:
      - run: echo
          bash ci/provision-toolchain.sh
      - run: cargo build
YAML
p14_fx F21 err 'a reusable-workflow job (job-level uses:) is refused as unclassifiable' <<'YAML'
on: [push]
jobs:
  f21:
    uses: ./.github/workflows/build.yml
  f21b:
    runs-on: ubuntu-latest
    steps:
      - run: bash ci/provision-toolchain.sh
      - run: cargo build
YAML
p14_fx F22 err 'job-level defaults: (it can change every run: shell) is refused' <<'YAML'
on: [push]
jobs:
  f22:
    runs-on: ubuntu-latest
    defaults:
      run:
        shell: cat {0}
    steps:
      - run: bash ci/provision-toolchain.sh
      - run: cargo build
YAML
p14_fx F23 err 'a quoted jobs: key is refused (it would hide every job)' <<'YAML'
on: [push]
"jobs":
  f23:
    runs-on: ubuntu-latest
    steps:
      - run: cargo build
YAML
p14_fx F24 err 'a steps: sequence at the job-key column (indentless) is refused' <<'YAML'
on: [push]
jobs:
  f24:
    runs-on: ubuntu-latest
    steps:
    - run: cargo build
    - run: bash ci/provision-toolchain.sh
YAML
p14_fx F25 err 'a second YAML document is refused' <<'YAML'
on: [push]
jobs:
  f25:
    runs-on: ubuntu-latest
    steps:
      - run: bash ci/provision-toolchain.sh
      - run: cargo build
---
jobs:
  f25b:
    steps:
      - run: cargo build
YAML
p14_fx F26 ok 'the shapes this repo uses are classified: name/shell: bash/run, a literal block whose one command is the provision, --system' <<'YAML'
name: p14-f26
on: [push]
jobs:
  f26a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
        with:
          persist-credentials: false
      # A comment at the step column.
      - name: Provision toolchain
        shell: bash
        run: |
          # The pin: ci/rust-toolchain.version.
          bash ci/provision-toolchain.sh
      - name: build
        shell: bash
        run: |
          cargo build
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
  f26b:
    runs-on: ubuntu-latest
    steps:
      - name: system only
        run: bash scripts/ci-provision.sh --system
      - run: python3 -m pytest bench
YAML
p14_fx F27 ok 'four-space job keys with provision first are ok' <<'YAML'
on: [push]
jobs:
    f27:
        runs-on: ubuntu-latest
        steps:
          - run: scripts/ci-provision.sh
          - run: bash scripts/ci-test.sh
YAML

# F6: .githooks/pre-commit validates the pin as one full line matching
# ^[0-9]+\.[0-9]+\.[0-9]+$ (a trailing CR from CRLF allowed) before exporting RUSTUP_TOOLCHAIN.
PCTREE="$SCRATCH/precommit"
PCSTUBS="$SCRATCH/precommit-stubs"
PCLOG="$SCRATCH/precommit-calls"
mkdir -p "$PCTREE/ci" "$PCTREE/.githooks" "$PCSTUBS"
cp .githooks/pre-commit "$PCTREE/.githooks/pre-commit"
printf '#!/bin/sh\necho "cargo $* RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN:-}" >> "%s"\n' "$PCLOG" > "$PCSTUBS/cargo"
chmod +x "$PCSTUBS/cargo"
pc_case() { # <label> <printf format for the pin bytes> <want exit> [expected RUSTUP_TOOLCHAIN]
  local label=$1 fmt=$2 want=$3 tool=${4:-} got=0 out
  CASES=$((CASES + 1))
  : > "$PCLOG"
  # shellcheck disable=SC2059 # the format is the case's literal pin bytes
  printf "$fmt" > "$PCTREE/ci/rust-toolchain.version"
  out=$(cd "$PCTREE" && env -i PATH="$PCSTUBS:/usr/bin:/bin" HOME="$SCRATCH/home" \
    sh .githooks/pre-commit 2>&1) || got=$?
  if [ "$got" -ne "$want" ]; then
    fail "F6[$label]: exit $got, expected $want: $out"
    return 1
  fi
  if [ "$want" -eq 0 ]; then
    if [ "$(cat "$PCLOG")" != "cargo fmt --all --check RUSTUP_TOOLCHAIN=$tool" ]; then
      fail "F6[$label]: cargo saw '$(cat "$PCLOG")', expected RUSTUP_TOOLCHAIN=$tool"
    else pass "F6[$label]: pin accepted, RUSTUP_TOOLCHAIN=$tool exported to cargo"; fi
  elif [ -s "$PCLOG" ]; then
    fail "F6[$label]: cargo ran on a refused pin: $(cat "$PCLOG")"
  elif ! grep -q 'does not pin an exact version' <<<"$out"; then
    fail "F6[$label]: refused without the version message: $out"
  else pass "F6[$label]: malformed pin refused before cargo"; fi
}
pc_case 'too-many-parts' '1.98.1.4\n' 1
pc_case 'trailing-dot' '1.98.1.\n' 1
pc_case 'two-lines' '1.98.1\njunk\n' 1
pc_case 'empty' '' 1
pc_case 'exact' '1.98.1\n' 0 '1.98.1'
pc_case 'crlf' '1.98.1\r\n' 0 '1.98.1'

echo
if [ "$FAILS" -ne 0 ]; then
  echo "CI-PROVISION-TEST FAILED: $FAILS of $CASES case(s) failed"
  exit 1
fi
echo "CI-PROVISION-TEST ok: $CASES case(s) pass"
