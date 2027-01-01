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
#   P14    provision first, by allowlist (chela#164 b.1, rounds 2-3), over every entry of
#          .github/workflows: *.yml and *.yaml are read; a dot-file or a .yml/.yaml name in
#          another case is refused, never skipped. In every job with steps: the FIRST run: step
#          is the provision step, only actions/checkout at a sha on P14_CHECKOUT_SHAS (keys
#          name/id/uses/with; inputs persist-credentials/fetch-depth/ref) may come before it,
#          and a job that never provisions must be on P14_EXEMPT_REAL (workflow basename:job
#          id); an exemption that names no job, or a job on it that provisions, is refused, and
#          an exempt job whose text names cargo is BAD. Cargo detection is NOT the gate:
#          whatever runs before the provision step is BAD, however it hides cargo. The provision
#          step is a run: with only name/id/shell (bash) beside it whose ONE command line is
#          `[bash ][./]scripts/ci-provision.sh` or `[bash ][./]ci/provision-toolchain.sh`
#          (comment lines skipped in a `|` block, not in a folded `>` one). After it, a step's
#          if: is absent or exactly `always() && steps.<provision id>.outcome == 'success'`
#          (case and spacing folded, an outer ${{ }} dropped); any other if: is BAD.
#          Closed tables, not denylists (round 3): env names at every level are P14_ENV_NAMES
#          spelled exactly (so Path, rustup_toolchain, CDPATH are refused), and a name in
#          P14_ENV_OK_LINES takes only its exact `KEY: value` lines; a value that opens a flow
#          collection is one of P14_FLOW_OK_LINES; and before any parsing every byte is
#          printable ASCII or LF, or part of a P14_UTF8_OK sequence (so tab, CR, NEL,
#          U+2028/2029 and NUL are refused).
#          The reader is awk, not a YAML parser (this self-test is dependency-free per
#          ci/test-gate-dependencies.sh), and it refuses (ERR Enn) what it cannot classify:
#          document markers, bare `-`, `?` keys, anchors/aliases/tags, quoted keys, continued
#          plain scalars, quoted scalars not closed on their line (anywhere in the file),
#          block scalars on any key but run: and with: inputs, column-0 keys other than
#          name/run-name/on/permissions/env/concurrency/jobs (so top-level defaults:),
#          duplicate top/job/step/env/with keys, unknown job keys (uses:, defaults:,
#          container:, ...) and step keys, lines between measured columns, inline
#          jobs:/steps:/env:/with:, a step without exactly one of run:/uses:, a job without
#          steps:, an empty file or directory, and no provisioned job at all. The real run
#          asserts the exact PROV/EXEMPT list. Nothing is read from the caller's environment
#          (no P14_WORKFLOWS override).
#   F*/E*/N* P14 fixtures in a temp dir: F4/F26/F27/F29/F31/F35 accepted shapes (4-space,
#          `-   `, exempt, case-folded guard, the listed non-ASCII); F3/F7/F9-F12/F14-F16/F30/
#          F32-F34/F36 BAD (run before provision, non-provision lookalikes, hidden cargo,
#          disallowed uses:, never provisioned, a neutered provision step, an if: other than
#          the guard, exempt job naming cargo, a *.yaml file, an unlisted checkout sha, a
#          sibling input after a with: block scalar); E01-E61 and N* one or more fixtures per
#          refusal, asserted by its code (env names and pinned values once per case, bytes
#          once per kind).
#   P21    CDPATH cannot redirect scripts/ci-provision.sh or ci/provision-toolchain.sh (both
#          unset it before their relative cd).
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
cp ci/provision-toolchain.sh ci/refuse-cargo-config.sh "$B3TREE/ci/"
git -C "$B3TREE" init -q  # refuse-cargo-config.sh reads the index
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

# P21 (chela#164 round 3, B-I3): CDPATH cannot redirect either provision script. Both cd to
# `$(dirname "$0")/..`, a relative path when the workflow runs `bash scripts/ci-provision.sh`;
# with CDPATH set, bash would look it up there first. The decoy tree under evil/ holds its own
# provision script (it leaves a marker) and its own pin (9.9.9).
CDT="$SCRATCH/cdpath"
mkdir -p "$CDT/ci" "$CDT/scripts" "$CDT/evil/ci" "$CDT/evil/scripts"
cp scripts/ci-provision.sh "$CDT/scripts/"
cp ci/provision-toolchain.sh ci/refuse-cargo-config.sh "$CDT/ci/"
git -C "$CDT" init -q
printf '1.98.1\n' > "$CDT/ci/rust-toolchain.version"
printf '9.9.9\n' > "$CDT/evil/ci/rust-toolchain.version"
printf '#!/bin/sh\n: > "%s"\n' "$SCRATCH/cdpath-decoy-ran" > "$CDT/evil/ci/provision-toolchain.sh"
for p21 in scripts/ci-provision.sh ci/provision-toolchain.sh; do
  CASES=$((CASES + 1))
  : > "$B3_ENV"; rm -f "$SCRATCH/cdpath-decoy-ran"
  P21_EC=0
  P21_OUT=$(cd "$CDT" && env -i PATH="$STUBS:/usr/bin:/bin" HOME="$SCRATCH/home" CDPATH="$CDT/evil" \
    GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=self-hosted GITHUB_ENV="$B3_ENV" bash "$p21" 2>&1) || P21_EC=$?
  if [ "$P21_EC" -ne 0 ]; then fail "P21-cdpath[$p21]: exit $P21_EC: $P21_OUT"
  elif [ -e "$SCRATCH/cdpath-decoy-ran" ]; then fail "P21-cdpath[$p21]: CDPATH ran the decoy provision script"
  elif [ "$(cat "$B3_ENV")" != "RUSTUP_TOOLCHAIN=1.98.1" ]; then fail "P21-cdpath[$p21]: exported '$(cat "$B3_ENV")', expected the tree's own pin 1.98.1"
  else pass "P21-cdpath[$p21]: CDPATH does not redirect the script's cd"; fi
done

# CC (#164): a tracked .cargo is refused by both provision scripts, on every runner and locally, before
# any tool runs. The entries are put in the index only (update-index), so every letter case, symlink
# and submodule shape works on any file system.
CCT="$SCRATCH/cc"
mkdir -p "$CCT/ci" "$CCT/scripts"
cp scripts/ci-provision.sh "$CCT/scripts/"
cp ci/provision-toolchain.sh ci/refuse-cargo-config.sh ci/rust-toolchain.version "$CCT/ci/"
git -C "$CCT" init -q
CC_BLOB=$(printf 'x' | git -C "$CCT" hash-object -w --stdin)
CC_COMMIT=0123456789abcdef0123456789abcdef01234567
CC_OUT=""
cc_run() { # cc_run <script> <local|self-hosted|github-hosted> [ARG]; sets CC_OUT, returns the exit code
  # shellcheck disable=SC2206 # CC_ENV is a word list: more variables for a case
  local script=$1 vars=(${CC_ENV:-})
  [ "$2" = local ] || vars+=(GITHUB_ACTIONS=true RUNNER_ENVIRONMENT="$2" GITHUB_ENV="$SCRATCH/github-env-cc")
  shift 2
  : > "$LOG"
  : > "$SCRATCH/github-env-cc"
  CC_OUT=$(env -i PATH="$STUBS:/usr/bin:/bin" HOME="$SCRATCH/home" ${vars[@]+"${vars[@]}"} bash "$CCT/$script" "$@" 2>&1)
}
cc_modes() { # cc_modes <case> <0|1>: every script and runner; 1 = refused by name with no tool run
  local name=$1 want=$2 mode ec bad=""
  CASES=$((CASES + 1))
  for mode in "scripts/ci-provision.sh local" "scripts/ci-provision.sh self-hosted" "scripts/ci-provision.sh github-hosted" \
    "scripts/ci-provision.sh github-hosted --system" "ci/provision-toolchain.sh local" "ci/provision-toolchain.sh github-hosted"; do
    ec=0
    # shellcheck disable=SC2086 # the mode is a word list
    cc_run $mode || ec=$?
    if [ "$ec" -ne "$want" ]; then bad+=" [$mode: exit $ec: $CC_OUT]"
    elif [ "$want" -eq 1 ] && ! grep -q '^::error::refuse-cargo-config: ' <<<"$CC_OUT"; then bad+=" [$mode: not named: $CC_OUT]"
    elif [ "$want" -eq 1 ] && [ -s "$LOG" ]; then bad+=" [$mode: a tool ran first: $(head -1 "$LOG")]"; fi
  done
  if [ -n "$bad" ]; then fail "$name:$bad"; else pass "$name: exit $want in all 6 modes"; fi
}
cc_case() { # cc_case <case> <0|1> <mode> <object> <path>: the index holds only this entry
  git -C "$CCT" read-tree --empty
  git -C "$CCT" update-index --add --cacheinfo "$3,$4,$5"
  cc_modes "$1" "$2"
}
cc_case CC1-config-toml 1 100644 "$CC_BLOB" .cargo/config.toml
cc_case CC2-config 1 100644 "$CC_BLOB" .cargo/config
cc_case CC3-any-directory 1 100644 "$CC_BLOB" crates/chela/.cargo/config.toml
cc_case CC4-letter-case 1 100644 "$CC_BLOB" crates/.CARGO/Config.TOML
cc_case CC5-config-symlink 1 120000 "$CC_BLOB" .cargo/config.toml
cc_case CC6-dir-symlink 1 120000 "$CC_BLOB" vendor/x/.cargo
cc_case CC7-dir-submodule 1 160000 "$CC_COMMIT" .Cargo
cc_case CC8-trailing-dot 1 100644 "$CC_BLOB" crates/.Cargo./config.toml
cc_case CC9-control-other-names 0 100644 "$CC_BLOB" docs/cargo/config.toml
cc_case CC15-other-file 1 100644 "$CC_BLOB" tools/.cargo/env
cc_case CC11-trailing-space 1 100644 "$CC_BLOB" 'crates/.cargo /config.toml'
cc_case CC12-trailing-space-symlink 1 120000 "$CC_BLOB" 'vendor/x/.CARGO '
CC_ENV=GIT_LITERAL_PATHSPECS=1 cc_case CC13-literal-pathspecs-env 1 100644 "$CC_BLOB" .cargo/config.toml
# CC14: a tracked name is printed so that the runner cannot read it as a workflow command.
cc_case CC14-command-like-name 1 100644 "$CC_BLOB" '::notice::x/##[debug]y/.cargo/config.toml'
CASES=$((CASES + 1))
if grep -qE '^[[:space:]]*::notice|##\[' <<<"$CC_OUT" || ! grep -q '^refuse-cargo-config: tracked: ::notice::x/' <<<"$CC_OUT"; then
  fail "CC14-command-like-name: printed as a workflow command, or not at all: $CC_OUT"
else pass "CC14-command-like-name: the name follows fixed text"; fi
# CC10: an index git cannot read is a refusal, not a pass.
printf 'not an index' > "$CCT/.git/index"
cc_modes CC10-git-fails 1

# CC16 (#545 668-5): ci/provision-toolchain.sh runs the refusal, so every `paths:` list that
# names the one must name the other; another list in the same file does not excuse it.
cc16_paths() {
  awk -v sq="'" '
  function flush() {
    if (in_list && has_prov) {
      saw_prov = 1
      if (!has_refuse) bad = bad (bad == "" ? "" : " ") file ":" listline
    }
    in_list = 0; has_prov = 0; has_refuse = 0
  }
  FNR == 1 { flush(); file = FILENAME }
  /^[[:space:]]*paths:[[:space:]]*(#.*)?$/ { flush(); in_list = 1; listline = FNR; next }
  in_list && /^[[:space:]]*-[[:space:]]+/ {
    line = $0; sub(/^[[:space:]]*-[[:space:]]+/, "", line); sub(/[[:space:]]+$/, "", line)
    q = substr(line, 1, 1)
    if ((q == sq || q == "\"") && substr(line, length(line), 1) == q) line = substr(line, 2, length(line) - 2)
    if (line == "ci/provision-toolchain.sh") has_prov = 1
    if (line == "ci/refuse-cargo-config.sh") has_refuse = 1
    next
  }
  in_list && !/^[[:space:]]*(#|$)/ { flush() }
  END { flush(); if (bad != "") print "list " bad; else if (!saw_prov) print "no-list-found" }
' "$@"
}
CASES=$((CASES + 1))
CC16=$(cc16_paths .github/workflows/*.yml)
if [ -z "$CC16" ]; then pass "CC16-paths: every paths: list with ci/provision-toolchain.sh has ci/refuse-cargo-config.sh"
else fail "CC16-paths: ci/refuse-cargo-config.sh is not beside ci/provision-toolchain.sh in: $CC16"; fi

CC16_FIXTURE="$SCRATCH/cc16-comment.yml"
cat > "$CC16_FIXTURE" <<'YAML'
on:
  push:
    paths: # provision trigger
      - 'ci/provision-toolchain.sh'
YAML
CASES=$((CASES + 1))
CC16=$(cc16_paths "$CC16_FIXTURE")
if [ "$CC16" = "list $CC16_FIXTURE:3" ]; then pass "CC16-comment: paths: with a comment is checked and the workflow file and line are named"
else fail "CC16-comment: expected list $CC16_FIXTURE:3, got '$CC16'"; fi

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

# P14 (chela#164 b.1, rounds 2-3): provision first, by allowlist. In every job with steps: the
# first run: step is the provision step, only actions/checkout at a listed sha may come
# before it, and a job that never provisions must be on P14_EXEMPT_REAL below. The reader
# refuses (ERR Enn) every shape it cannot classify; see the header for the rules. Records:
#   ERR <file>:<line>: Enn <reason>   refused shape (the whole check fails)
#   PROV <file>:<job>                 provisions first
#   EXEMPT <file>:<job>               on the exempt list and never provisions
#   BAD <file>:<job>: <reason>        a rule is broken
# Jobs that never build. Adding one here is a reviewed edit of a guarded file (ci-change).
P14_EXEMPT_REAL="bench.yml:bench ci.yml:check ci.yml:linux-repeat ci.yml:bench-separation gate-rules-guard.yml:gate-rules-guard release.yml:verify release.yml:attest"
# Closed tables (round 3): what the workflows use today, and nothing else. Each is a reviewed
# edit of this guarded file; anything outside them is refused, never classified.
# Env names allowed at any level (workflow, job, step), spelled exactly: any other name, and any
# other spelling of these (Path, rustup_toolchain, CDPATH, ...), is refused.
P14_ENV_NAMES="B_AARCH64_DARWIN B_AARCH64_LINUX B_SUMS B_X86_DARWIN B_X86_LINUX BASE_REF BASE_SHA
BENCH_ALLOW_PRIVATE_CORPUS_SKIP BENCH_MAX_SKIPS BENCH_REQUIRE_BWRAP BUILD BUILD_COMPLETED CARGO_TERM_COLOR
CHELA_REQUIRE_CONFINEMENT CI_TEST_PARTITION EXPECTED_BLOBS_SHA256 GATES_RESULT GH_REPO GH_TOKEN
HEAD_REF HEAD_SHA OS PATH PR_NUMBER REF REPEAT_COUNT REPO SHA SHARD_RESULT TAG TARGET TEST
TEST_COMPLETED TEST_PART TEST_RESULT VENDOR_AUDIT_REQUIRE_UPSTREAM VERSION"
# Env names whose value is pinned as well: a KEY named here takes only these exact lines.
P14_ENV_OK_LINES='PATH: /home/runner/.cargo/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin
PATH: /usr/local/bin:/usr/bin:/bin:/usr/sbin
CARGO_TERM_COLOR: never'
# The actions/checkout sha(s) the workflows pin; only these may come before provision.
P14_CHECKOUT_SHAS="11d5960a326750d5838078e36cf38b85af677262"
# The flow collections the workflows use, as exact lines (indentation stripped). Any other value
# that opens with [ or { is refused.
P14_FLOW_OK_LINES='branches: [main]
types: [opened, synchronize, reopened, ready_for_review]
types: [opened, synchronize, reopened, labeled, unlabeled, edited]
types: [opened, synchronize, reopened, labeled]
needs: [check-gates, check-test]
needs: [verify, build]
os: [macos-latest, windows-latest]
part: ["1/3", "2/3", "3/3"]
part: ["1/2", "2/2"]'
# The non-ASCII sequences the workflows use (UTF-8 for an em dash, a right arrow, >=, an
# ellipsis, and one Thai word): ordinary printable characters, none of them a YAML line break.
# Any other byte outside printable ASCII and LF (tab, CR, NEL, U+2028/2029, ...) is refused.
P14_UTF8_OK=$(printf '\342\200\224 \342\206\222 \342\211\245 \342\200\246 \340\270\231\340\270\270\340\270\224')
read -r -d '' P14_AWK <<'AWK' || true
  # Inputs (environment): P14_EXEMPT = space-separated <workflow basename>:<job id> of jobs
  # that never provision; P14_ENV_NAMES, P14_ENV_OK, P14_CHECKOUT_SHAS, P14_FLOW_OK and
  # P14_UTF8_OK = the closed tables above. Run under LC_ALL=C: every test is on bytes.
  # Every refusal is `ERR <file>:<line>: E<nn> <reason>`; each Enn has its own fixture.
  function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
  function err(code, msg) { print "ERR " wf ":" (atend ? lastfnr : FNR) ": " code " " msg; return 0 }
  function uncomment(v) { sub(/[ \t]+#.*$/, "", v); return trim(v) }
  function says_cargo(t) { return t ~ /(^|[^A-Za-z0-9_])cargo([^A-Za-z0-9_]|$)/ }
  # 1 if every byte of l is printable ASCII, or part of one of the P14_UTF8_OK sequences.
  function bytes_ok(l,    i, p) {
    for (i = 1; i <= nu8; i++) while ((p = index(l, u8[i])) > 0) l = substr(l, 1, p - 1) "x" substr(l, p + length(u8[i]))
    return l !~ /[^ -~]/
  }
  # One quoted scalar at the start of v: 1 if it closes on this line with nothing but a comment
  # after it, else 0.
  function quote_closes(v,    q, i, n, c, rest) {
    q = substr(v, 1, 1); n = length(v); i = 2
    while (i <= n) {
      c = substr(v, i, 1)
      if (q == "\"" && c == "\\") { i += 2; continue }
      if (c == q) {
        if (q == "'" && substr(v, i + 1, 1) == "'") { i += 2; continue }
        rest = trim(substr(v, i + 1))
        return rest == "" || rest ~ /^#/
      }
      i++
    }
    return 0
  }
  # A value on its key's (or item's) line. 0 = refused (ERR printed), 1 = ok, 2 = a block
  # scalar header (the caller decides whether this key may carry one).
  function check_value(v,    c, u) {
    v = trim(v)
    if (v == "" || v ~ /^#/) return 1
    c = substr(v, 1, 1)
    if (c ~ /[&*!%@`]/) return err("E05", "anchor, alias, tag or reserved indicator")
    if (c == "\"" || c == "'") { if (!quote_closes(v)) return err("E08", "quoted scalar not closed on its line"); return 1 }
    if (c == "[" || c == "{") {
      if (!(trim(line) in flowok)) return err("E09", "flow collection that is not one of the exact P14_FLOW_OK_LINES")
      return 1
    }
    if (c == "|" || c == ">") {
      if (v ~ /^[|>][-+0-9]*[ \t]*(#.*)?$/) return 2
      return err("E49", "malformed block scalar header")
    }
    return 1
  }
  # Splits a structural line into item / key / value (g_item, g_key, g_val, g_kcol).
  # 0 = refused (ERR printed), 1 = ok.
  function classify(line, ind,    b, pre) {
    b = substr(line, ind + 1); g_item = 0; g_key = ""; g_val = ""
    while (b ~ /^-([ ]|$)/) {
      if (b == "-") return err("E03", "bare `-` item (its value is on later lines)")
      g_item = 1; pre = b; sub(/^-[ ]+/, "", b)
    }
    g_kcol = length(line) - length(b)
    if (b ~ /^\?/) return err("E04", "explicit `?` key")
    if (b ~ /^[A-Za-z0-9_][A-Za-z0-9_.-]*:([ \t]|$)/) {
      g_key = b; sub(/:.*/, "", g_key); g_val = b; sub(/^[^:]*:/, "", g_val)
      return 1
    }
    if (g_item) { g_val = b; return 1 }
    if (b ~ /^["']/) return err("E06", "quoted key")
    return err("E07", "line is neither a plain key nor a list item (a continued scalar?)")
  }
  function block_start(col, isrun) { bs_active = 1; bs_col = col; bs_run = isrun }
  # env: lines, at any level. base = the column of the env: key.
  function env_line(line, ind,    kv, r) {
    if (envcol == -1) envcol = ind
    if (ind < envcol) return err("E20", "line between the env: key and its entries")
    if (ind > envcol) return err("E15", "env value continued on a deeper line")
    if (g_item || g_key !~ /^[A-Za-z_][A-Za-z0-9_]*$/) return err("E32", "env entry is not a plain NAME: value")
    if ((envscope SUBSEP g_key) in envseen) return err("E33", "duplicate env key " g_key)
    envseen[envscope SUBSEP g_key] = 1
    r = check_value(g_val)
    if (r == 0) return 0
    if (r == 2) return err("E48", "block scalar on env " g_key)
    kv = g_key ": " uncomment(g_val)
    if (!(g_key in envname)) return err("E34", "env name " g_key " is not on P14_ENV_NAMES (exact spelling)")
    if ((g_key in envpin) && !(kv in envok)) return err("E59", "env " g_key " has a value that is not in P14_ENV_OK_LINES")
    return 1
  }
  function with_line(line, ind,    r) {
    if (withcol == -1) withcol = ind
    if (ind < withcol) return err("E54", "line between the with: key and its inputs")
    if (ind > withcol) return err("E55", "with: input continued on a deeper line")
    if (g_item || g_key !~ /^[A-Za-z0-9_-]+$/) return err("E42", "with: input is not a plain key")
    if (g_key in s_with) return err("E57", "duplicate with: input " g_key)
    s_with[g_key] = 1
    r = check_value(g_val)
    if (r == 2) block_start(g_kcol, 0)
    return r != 0
  }
  function is_checkout(    ref, k) {
    if (s_uses !~ /^actions\/checkout@/) return 0
    ref = s_uses; sub(/^[^@]*@/, "", ref)
    if (!(ref in shaok)) return 0
    for (k in skeys) if (k !~ /^(name|id|uses|with)$/) return 0
    for (k in s_with) if (k !~ /^(persist-credentials|fetch-depth|ref)$/) return 0
    return 1
  }
  function is_provision(    n, i, cnt, cmd, lines, l, k) {
    for (k in skeys) if (k !~ /^(name|id|run|shell)$/) return 0
    if (s_shell != "" && s_shell != "bash") return 0
    n = split(s_run, lines, "\n"); cnt = 0; cmd = ""
    for (i = 1; i <= n; i++) {
      l = trim(lines[i])
      if (l == "" || (s_kind == "literal" && l ~ /^#/)) continue
      cnt++; cmd = l
    }
    return cnt == 1 && cmd ~ /^(bash[ \t]+)?(\.\/)?(scripts\/ci-provision\.sh|ci\/provision-toolchain\.sh)$/
  }
  function finish_step(    t) {
    if (!instep) return
    instep = 0
    if (s_has_run == s_has_uses) { err("E29", "step at line " s_line " needs exactly one of run: or uses:"); jobfail = 1; return }
    jobtext = jobtext "\n" s_run "\n" s_shell "\n" s_uses
    if (phase == 0) {
      if (s_has_uses) {
        if (!is_checkout()) { phase = 2; why = "step at line " s_line " (uses: " s_uses ") comes before the provision step; only actions/checkout at a P14_CHECKOUT_SHAS sha with persist-credentials/fetch-depth/ref may" }
      } else if (is_provision()) { phase = 1; provid = s_id }
      else { phase = 2; why = "the first run: step (line " s_line ") is not the provision step" }
      return
    }
    # After provision an if: is absent or exactly the guarded form (case and spacing folded,
    # an outer ${{ }} dropped). Any other if: is BAD: no status-function heuristic.
    if (phase == 1 && ("if" in skeys)) {
      t = tolower(s_if); gsub(/[ \t]+/, " ", t); t = trim(t)
      if (t ~ /^\$\{\{.*\}\}$/) t = trim(substr(t, 4, length(t) - 5))
      if (provid == "" || t != "always() && steps." tolower(provid) ".outcome == 'success'")
        badafter = badafter (badafter == "" ? "" : "; ") "step at line " s_line " has an if: other than `always() && steps.<provision id>.outcome == 'success'` (if: " s_if ")"
    }
  }
  function finish_job(    key) {
    finish_step()
    if (job == "") return
    key = base ":" job
    if (!hassteps) err("E36", "job " job " has no steps:")
    else if (!jobfail) {
      if (phase == 1) {
        if (key in exempt) err("E37", "job " job " provisions but is on the exempt list")
        else { print "PROV " wf ":" job; if (badafter != "") print "BAD " wf ":" job ": " badafter }
      } else if (key in exempt) {
        if (says_cargo(jobtext)) print "BAD " wf ":" job ": exempt job names cargo"
        else print "EXEMPT " wf ":" job
      } else print "BAD " wf ":" job ": " (phase == 0 ? "never provisions (and is not exempt)" : why)
    }
    if (key in exempt) exempt_seen[key] = 1
    job = ""; insteps = 0
  }
  function new_step() {
    finish_step()
    instep = 1; s_line = FNR; s_has_run = 0; s_has_uses = 0; s_run = ""; s_kind = ""; s_uses = ""
    s_shell = ""; s_if = ""; s_id = ""; curkey = ""; envmode = 0; withmode = 0
    split("", skeys); split("", s_with)
  }
  function step_key(line, ind,    r, v) {
    if (g_key in skeys) return err("E28", "duplicate step key " g_key)
    skeys[g_key] = 1; curkey = g_key; envmode = 0; withmode = 0
    if (g_key !~ /^(id|if|name|uses|run|working-directory|shell|with|env|continue-on-error|timeout-minutes)$/) return err("E27", "unknown step key " g_key)
    r = check_value(g_val)
    if (r == 0) return 0
    v = uncomment(g_val)
    if (r == 2) {
      if (g_key != "run") return err("E47", "block scalar on " g_key " (only run: and with: inputs may carry one)")
      s_has_run = 1; s_kind = (v ~ /^\|/) ? "literal" : "folded"; block_start(g_kcol, 1); return 1
    }
    if (g_key == "env" || g_key == "with") {
      if (v != "") return err("E52", g_key ": is not a block mapping")
      if (g_key == "env") { envmode = 1; envcol = -1; envscope = "s" FNR } else { withmode = 1; withcol = -1 }
      return 1
    }
    if (g_key == "run") {
      s_has_run = 1
      if (v ~ /^"[^"\\]*"$/ || v ~ /^'[^']*'$/) v = substr(v, 2, length(v) - 2)
      else if (v ~ /^["']/) return err("E31", "quoted run: value this reader cannot unquote")
      if (v == "") return err("E30", "run: with no value on its line")
      s_kind = "inline"; s_run = v
    } else if (g_key == "uses") { s_has_uses = 1; gsub(/^["']|["']$/, "", v); s_uses = v
    } else if (g_key == "shell") { gsub(/^["']|["']$/, "", v); s_shell = v
    } else if (g_key == "if") s_if = v
    else if (g_key == "id") s_id = v
    return 1
  }
  function end_file() {
    atend = 1
    finish_job()
    if (!seenjobs) err("E35", "no top-level jobs: key")
    atend = 0
  }
  BEGIN {
    n = split(ENVIRON["P14_EXEMPT"], ex, " "); for (i = 1; i <= n; i++) if (ex[i] != "") exempt[ex[i]] = 1
    n = split(ENVIRON["P14_ENV_OK"], ex, "\n")
    for (i = 1; i <= n; i++) if (ex[i] != "") { envok[ex[i]] = 1; k = ex[i]; sub(/:.*/, "", k); envpin[k] = 1 }
    n = split(ENVIRON["P14_ENV_NAMES"], ex, /[ \n]+/); for (i = 1; i <= n; i++) if (ex[i] != "") envname[ex[i]] = 1
    n = split(ENVIRON["P14_CHECKOUT_SHAS"], ex, " "); for (i = 1; i <= n; i++) if (ex[i] != "") shaok[ex[i]] = 1
    n = split(ENVIRON["P14_FLOW_OK"], ex, "\n"); for (i = 1; i <= n; i++) if (ex[i] != "") flowok[ex[i]] = 1
    n = split(ENVIRON["P14_UTF8_OK"], ex, " "); nu8 = 0; for (i = 1; i <= n; i++) if (ex[i] != "") u8[++nu8] = ex[i]
  }
  FNR == 1 {
    if (NR > 1) end_file()
    wf = FILENAME; sub(/^\.\//, "", wf); base = wf; sub(/.*\//, "", base)
    top = ""; injobs = 0; seenjobs = 0; J = -1; job = ""; bs_active = 0; envmode = 0; withmode = 0
    split("", topseen); split("", jobseen); split("", envseen)
  }
  {
    lastfnr = FNR
    line = $0
    # Bytes first, before any parsing: a tab, a CR (lone or CRLF), NEL, U+2028/2029 or any other
    # non-ASCII byte could be a line break or indentation to YAML but not to this reader.
    if (!bytes_ok(line)) { err("E58", "byte outside printable ASCII and LF (tab, CR, NEL, U+2028/2029, non-ASCII ...)"); next }
    match(line, /^ */); ind = RLENGTH
    if (bs_active) {
      if (trim(line) == "" || ind > bs_col) { if (bs_run) s_run = s_run "\n" line; next }
      bs_active = 0
    }
    if (trim(line) == "" || line ~ /^[ \t]*#/) next
    if (line ~ /^(---|\.\.\.)([ \t]|$)/) { err("E01", "YAML document marker"); next }
    if (!classify(line, ind)) next
    if (ind == 0) {
      if (injobs) { finish_job(); injobs = 0 }
      envmode = 0
      if (g_item || g_key !~ /^(name|run-name|on|permissions|env|concurrency|jobs)$/) { err("E11", "top-level key is not one of name, run-name, on, permissions, env, concurrency, jobs"); top = ""; next }
      if (g_key in topseen) { err("E12", "duplicate top-level key " g_key); top = ""; next }
      topseen[g_key] = 1; top = g_key
      r = check_value(g_val)
      if (r == 0) next
      if (r == 2) { err("E10", "block scalar on " g_key); next }
      if (top == "jobs" || top == "env") {
        if (uncomment(g_val) != "") { err(top == "jobs" ? "E13" : "E14", top ": is not a block mapping"); next }
        if (top == "jobs") { seenjobs = 1; injobs = 1; J = -1 }
        else { envmode = 1; envcol = -1; envscope = "top" }
      }
      next
    }
    if (!injobs) {
      if (top == "env") { env_line(line, ind); next }
      r = check_value(g_val)
      if (r == 2) err("E44", "block scalar under " top)
      next
    }
    # Columns are measured, never assumed: the first line under jobs: sets the job-id column,
    # the first line under a job its key column, the first under steps: the item column, the
    # first key after `- ` the step-key column.
    if (J == -1) J = ind
    if (ind < J) { err("E16", "line between column 0 and the job-id column"); next }
    if (ind == J) {
      finish_job()
      if (g_item || g_key !~ /^[A-Za-z0-9_-]+$/ || uncomment(g_val) != "") { err("E21", "job id is not a plain key with a block value"); next }
      if (g_key in jobseen) { err("E22", "duplicate job id " g_key); next }
      jobseen[g_key] = 1
      job = g_key; K = -1; insteps = 0; hassteps = 0; phase = 0; provid = ""; why = ""; badafter = ""
      jobtext = ""; jobfail = 0; envmode = 0; split("", jkeys)
      next
    }
    if (job == "") next
    if (K == -1) K = ind
    if (ind < K) { err("E17", "line between the job-id and job-key columns"); next }
    if (ind == K) {
      finish_step(); insteps = 0; envmode = 0
      if (g_item || g_key == "") { err("E43", "job key is not a plain key"); next }
      if (g_key !~ /^(name|needs|if|runs-on|permissions|strategy|timeout-minutes|env|outputs|steps)$/) { err("E23", "job key " g_key " is unknown or unclassifiable (uses:, defaults:, container:, ...)"); jobfail = 1; next }
      if (g_key in jkeys) { err("E24", "duplicate job key " g_key); jobfail = 1; next }
      jkeys[g_key] = 1
      r = check_value(g_val)
      if (r == 0) next
      if (r == 2) { err("E45", "block scalar on job key " g_key); next }
      if (g_key == "steps" || g_key == "env") {
        if (uncomment(g_val) != "") { err(g_key == "steps" ? "E50" : "E51", g_key ": is not a block " (g_key == "steps" ? "sequence" : "mapping")); jobfail = 1; next }
        if (g_key == "steps") { insteps = 1; hassteps = 1; S = -1; C = -1 }
        else { envmode = 1; envcol = -1; envscope = "j" FNR }
      }
      next
    }
    if (!insteps) {
      if (envmode) { env_line(line, ind); next }
      r = check_value(g_val)
      if (r == 2) err("E46", "block scalar under job key")
      next
    }
    if (S == -1) {
      if (!g_item) { err("E53", "first line under steps: is not a `- key:` item"); jobfail = 1; next }
      S = ind
    }
    if (ind < S) { err("E18", "line between the job-key and step-item columns"); next }
    if (ind == S) {
      if (!g_item || g_key == "") { err("E25", "step is not a block mapping opened by `- key:`"); jobfail = 1; next }
      new_step()
      C = g_kcol
      if (!step_key(line, ind)) jobfail = 1
      next
    }
    if (ind < C) { err("E19", "line between the step-item and step-key columns"); next }
    if (ind == C) {
      if (g_item) { err("E26", "step key is not a plain key"); jobfail = 1; next }
      if (!step_key(line, ind)) jobfail = 1
      next
    }
    if (envmode) { if (!env_line(line, ind)) jobfail = 1; next }
    if (withmode) { if (!with_line(line, ind)) jobfail = 1; next }
    err("E56", "value of " curkey " continued on a deeper line"); jobfail = 1
  }
  END {
    if (NR > 0) end_file()
    for (k in exempt) if (!(k in exempt_seen)) print "ERR " k ": E38 stale exemption: no such job"
  }
AWK
# p14_check_dir <dir> <exempt list>: the reader over <dir>/*.yml and <dir>/*.yaml. Prints the
# records; 0 only with no ERR and no BAD and at least one PROV job. Nothing is read from the
# caller's environment: the real run and every fixture pass their own dir and exempt list.
p14_check_dir() {
  local dir=$1 files=() f b n out
  case "$dir" in /*) ;; *) dir="./$dir" ;; esac   # never an operand awk could take for `a=b`
  for f in "$dir"/* "$dir"/.*; do
    [ -e "$f" ] || [ -L "$f" ] || continue
    b=${f##*/}
    case "$b" in .|..) continue ;; esac
    # A dot-file, or a .yml/.yaml name in another case, is refused, not skipped: GitHub may
    # run it, and this reader would not see it.
    case "$b" in
      .*) echo "ERR ${f#./}:0: E61 dot-file in the workflow directory"; return 1 ;;
      *.yml|*.yaml) ;;
      *) case "$(printf '%s' "$b" | tr 'A-Z' 'a-z')" in
           *.yml|*.yaml) echo "ERR ${f#./}:0: E61 workflow file name not in lower-case .yml/.yaml"; return 1 ;;
         esac
         continue ;;
    esac
    if [ ! -s "$f" ]; then echo "ERR ${f#./}:0: E39 empty workflow file"; return 1; fi
    n=$(LC_ALL=C tr -cd '\000' < "$f" | wc -c)
    if [ $((n)) -ne 0 ]; then echo "ERR ${f#./}:0: E60 NUL byte"; return 1; fi
    files+=("$f")
  done
  if [ "${#files[@]}" -eq 0 ]; then echo "ERR ${dir#./}: E40 no workflow file"; return 1; fi
  if ! out=$(LC_ALL=C P14_EXEMPT="$2" P14_ENV_OK="$P14_ENV_OK_LINES" P14_ENV_NAMES="$P14_ENV_NAMES" \
    P14_CHECKOUT_SHAS="$P14_CHECKOUT_SHAS" P14_FLOW_OK="$P14_FLOW_OK_LINES" P14_UTF8_OK="$P14_UTF8_OK" \
    awk "$P14_AWK" "${files[@]}"); then
    printf '%s\n' "$out"; echo "ERR ${dir#./}: awk failed"; return 1
  fi
  [ -z "$out" ] || printf '%s\n' "$out"
  if grep -q '^ERR \|^BAD ' <<<"$out"; then return 1; fi
  if ! grep -q '^PROV ' <<<"$out"; then echo "ERR ${dir#./}: E41 no provisioned job"; return 1; fi
}
CASES=$((CASES + 1))
P14_WANT='EXEMPT .github/workflows/bench.yml:bench
EXEMPT .github/workflows/ci.yml:bench-separation
EXEMPT .github/workflows/ci.yml:check
EXEMPT .github/workflows/ci.yml:linux-repeat
EXEMPT .github/workflows/gate-rules-guard.yml:gate-rules-guard
EXEMPT .github/workflows/release.yml:attest
EXEMPT .github/workflows/release.yml:verify
PROV .github/workflows/ci.yml:check-gates
PROV .github/workflows/ci.yml:check-test
PROV .github/workflows/ci.yml:linux-repeat-shard
PROV .github/workflows/portability.yml:portability
PROV .github/workflows/release.yml:build
PROV .github/workflows/tui-matrix.yml:tui-matrix'
if ! p14_out=$(p14_check_dir .github/workflows "$P14_EXEMPT_REAL"); then
  fail "P14-workflow-provision: $(tr '\n' ' ' <<<"$p14_out")"
elif [ "$(LC_ALL=C sort <<<"$p14_out")" != "$P14_WANT" ]; then
  fail "P14-workflow-provision: the job list changed; got: $(tr '\n' ' ' <<<"$p14_out")"
else pass "P14-workflow-provision: the 6 building jobs provision first, the 7 others are exempt (exact list)"; fi

# P14 fixtures. p14_fx <id> <want> <description> [exempt list] < workflow, written to
# $P14TREE/<id>/${P14_FX_FILE:-workflow.yml}. want = ok; Enn (that refusal, by code);
# bad:<job>[,<job>...] (exactly those jobs BAD, no ERR).
P14TREE="$SCRATCH/p14"
P14_SHA=11d5960a326750d5838078e36cf38b85af677262
p14_fx() {
  local id=$1 want=$2 desc=$3 exempt=${4:-} out rc=0 j miss="" file
  file="$P14TREE/$id/${P14_FX_FILE:-workflow.yml}"
  mkdir -p "$P14TREE/$id"
  LC_ALL=C sed "s/@SHA@/$P14_SHA/g" > "$file"   # byte fixtures are not valid UTF-8
  CASES=$((CASES + 1))
  out=$(p14_check_dir "$P14TREE/$id" "$exempt") || rc=$?
  case "$want" in
    ok) if [ "$rc" -eq 0 ]; then pass "P14-$id: $desc"; else fail "P14-$id: expected ok: $(tr '\n' ' ' <<<"$out")"; fi ;;
    E[0-9][0-9]) if [ "$rc" -ne 0 ] && grep -q "^ERR [^ ]*: $want " <<<"$out"; then pass "P14-$id: $want $desc"
         else fail "P14-$id: expected ERR $want: $(tr '\n' ' ' <<<"$out")"; fi ;;
    bad:*) for j in $(tr ',' ' ' <<<"${want#bad:}"); do grep -qF "BAD $file:$j: " <<<"$out" || miss="$miss $j"; done
       if [ "$rc" -eq 0 ] || [ -n "$miss" ]; then fail "P14-$id: job(s)${miss:- ?} not reported BAD: $(tr '\n' ' ' <<<"$out")"
       elif grep -q '^ERR ' <<<"$out"; then fail "P14-$id: an ERR instead of a clean BAD: $(tr '\n' ' ' <<<"$out")"
       elif [ "$(grep -c '^BAD ' <<<"$out")" -ne "$(tr ',' '\n' <<<"${want#bad:}" | grep -c .)" ]; then fail "P14-$id: other jobs reported BAD: $(tr '\n' ' ' <<<"$out")"
       else pass "P14-$id: $desc"; fi ;;
    *) fail "P14-$id: bad fixture want '$want'" ;;
  esac
}
# --- accepted shapes ---
p14_fx F4 ok 'checkout (sha) then provision then cargo is ok' <<'YAML'
name: p14-f4
on: push
jobs:
  f4:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@@SHA@
      - run: bash ci/provision-toolchain.sh
      - run: cargo build
YAML
p14_fx F26 ok 'the shapes this repo uses: comments, name/id/shell: bash, a literal provision block, with: inputs and a with: block scalar, flow and quoted values, allowed env, the guarded always() form' <<'YAML'
name: "p14 f26"
on:
  push:
    paths:
      - 'ci/**'
      - "scripts/x.sh"
permissions:
  contents: read
concurrency:
  group: g-${{ github.ref }}
  cancel-in-progress: false
env:
  # The one PATH value the exception table allows.
  PATH: /usr/local/bin:/usr/bin:/bin:/usr/sbin
jobs:
  f26a:
    name: f26 (${{ matrix.os }})
    runs-on: ${{ matrix.os }}
    timeout-minutes: 5
    strategy:
      fail-fast: false
      matrix:
        os: [macos-latest, windows-latest]
        part: ["1/2", "2/2"]
    env:
      REPEAT_COUNT: "3"
    steps:
      - uses: actions/checkout@@SHA@ # v4
        with:
          persist-credentials: false
          fetch-depth: 0
      # A comment at the step column.
      - name: Provision toolchain
        id: provision
        shell: bash
        run: |
          # The pin: ci/rust-toolchain.version.
          bash ci/provision-toolchain.sh
      - name: build
        shell: bash
        env:
          TEST: '1'
        run: |
          cargo build
      - name: logs
        if: always() && steps.provision.outcome == 'success'
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
        with:
          name: logs-${{ matrix.os }}
          path: |
            build.log
            test.log
YAML
p14_fx F27 ok 'four-space job keys and a `-   ` item: every column is measured' <<'YAML'
on: push
jobs:
    f27:
        runs-on: x
        steps:
          -   uses: actions/checkout@@SHA@
              with:
                  persist-credentials: false
          -   name: provision
              run: scripts/ci-provision.sh
          -   run: bash scripts/ci-test.sh
YAML
# Fed by process substitution, never a pipe: a pipe would run p14_fx in a subshell, and its
# fail() would not reach FAILS.
p14_fx F28 E58 'a CRLF workflow is refused: the CR is a byte outside printable ASCII' < <(printf 'on: push\njobs:\n  crlf:\n    runs-on: x\n    steps:\n      - run: bash ci/provision-toolchain.sh\n      - run: cargo build\n' | sed 's/$/\r/')
p14_fx F29 ok 'a job on the exempt list that never provisions is EXEMPT' 'workflow.yml:lint' <<'YAML'
on: push
jobs:
  lint:
    runs-on: x
    steps:
      - uses: actions/checkout@@SHA@
      - run: echo nothing to build
  build:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
YAML
# --- provision first ---
p14_fx F3 bad:f3 'a cargo step before the provision step' <<'YAML'
on: push
jobs:
  f3:
    runs-on: x
    steps:
      - uses: actions/checkout@@SHA@
      - run: cargo build
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx F7 bad:f7echo,f7comment,f7folded,f7system,f7true,f7semi 'only a step whose one command runs the script provisions: not echo, a comment, a folded comment, --system, || true, `; true`' <<'YAML'
on: push
jobs:
  f7echo:
    runs-on: x
    steps:
      - run: echo bash ci/provision-toolchain.sh
  f7comment:
    runs-on: x
    steps:
      - run: |
          # bash ci/provision-toolchain.sh
          true
  f7folded:
    runs-on: x
    steps:
      - run: >
          # skip
          bash ci/provision-toolchain.sh
  f7system:
    runs-on: x
    steps:
      - run: bash scripts/ci-provision.sh --system
  f7true:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh || true
  f7semi:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh; true
YAML
p14_fx F9 bad:f9 'four-space job keys: a run before provision is still seen' <<'YAML'
on: push
jobs:
    f9:
        runs-on: x
        steps:
            -   run: echo hi
            -   run: bash ci/provision-toolchain.sh
YAML
p14_fx F10 bad:f10quote,f10var,f10make,f10ws,f10cd,f10script 'cargo hidden from a text search does not matter: any run: before provision is BAD' <<'YAML'
on: push
jobs:
  f10quote:
    runs-on: x
    steps:
      - run: c''argo test
      - run: bash ci/provision-toolchain.sh
  f10var:
    runs-on: x
    env:
      TEST: cargo
    steps:
      - run: $TEST test
      - run: bash ci/provision-toolchain.sh
  f10make:
    runs-on: x
    steps:
      - run: make test
      - run: bash ci/provision-toolchain.sh
  f10ws:
    runs-on: x
    steps:
      - run: $GITHUB_WORKSPACE/scripts/ci-test.sh
      - run: bash ci/provision-toolchain.sh
  f10cd:
    runs-on: x
    steps:
      - run: cd scripts && ./ci-test.sh
      - run: bash ci/provision-toolchain.sh
  f10script:
    runs-on: x
    steps:
      - run: bash scripts/ci-test.sh
      - run: bash scripts/ci-provision.sh
YAML
p14_fx F11 bad:f11cache,f11local,f11tag,f11short,f11repo,f11path,f11if,f11upload,f11branch 'before provision only the pinned-sha checkout with persist-credentials/fetch-depth/ref' <<'YAML'
on: push
jobs:
  f11cache:
    runs-on: x
    steps:
      - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0
      - run: bash ci/provision-toolchain.sh
  f11local:
    runs-on: x
    steps:
      - uses: ./.github/actions/build
      - run: bash ci/provision-toolchain.sh
  f11tag:
    runs-on: x
    steps:
      - uses: actions/checkout@v4
      - run: bash ci/provision-toolchain.sh
  f11short:
    runs-on: x
    steps:
      - uses: actions/checkout@0bad
      - run: bash ci/provision-toolchain.sh
  f11repo:
    runs-on: x
    steps:
      - uses: actions/checkout@@SHA@
        with:
          repository: someone/else
      - run: bash ci/provision-toolchain.sh
  f11path:
    runs-on: x
    steps:
      - uses: actions/checkout@@SHA@
        with:
          path: ci
      - run: bash ci/provision-toolchain.sh
  f11if:
    runs-on: x
    steps:
      - uses: actions/checkout@@SHA@
        if: false
      - run: bash ci/provision-toolchain.sh
  f11upload:
    runs-on: x
    steps:
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
      - run: bash ci/provision-toolchain.sh
  f11branch:
    runs-on: x
    steps:
      - uses: actions/checkout@release-branch-name-of-forty-characters1
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx F12 bad:f12uses,f12run 'a job that never provisions and is not exempt is BAD' <<'YAML'
on: push
jobs:
  f12uses:
    runs-on: x
    steps:
      - uses: actions/checkout@@SHA@
  f12run:
    runs-on: x
    steps:
      - run: echo nothing to build
YAML
p14_fx F14 bad:f14if,f14coe,f14env,f14shell,f14wd,f14timeout 'a provision step with if:, continue-on-error:, env:, a non-bash shell:, working-directory: or timeout-minutes: does not count' <<'YAML'
on: push
jobs:
  f14if:
    runs-on: x
    steps:
      - if: false
        run: bash ci/provision-toolchain.sh
  f14coe:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
        continue-on-error: true
  f14env:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
        env:
          TEST: "1"
  f14shell:
    runs-on: x
    steps:
      - shell: cat {0}
        run: bash ci/provision-toolchain.sh
  f14wd:
    runs-on: x
    steps:
      - working-directory: /tmp
        run: bash ci/provision-toolchain.sh
  f14timeout:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
        timeout-minutes: 0
YAML
p14_fx F15 bad:f15 'the step-key column is measured after `-   `: an if: there makes the step conditional' <<'YAML'
on: push
jobs:
  f15:
    runs-on: x
    steps:
      -   run: bash ci/provision-toolchain.sh
          if: false
YAML
p14_fx F16 bad:f16 'a run: built from a ${{ }} expression is not the provision step' <<'YAML'
on: push
jobs:
  f16:
    runs-on: x
    steps:
      - run: ${{ matrix.cmd }}
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx F30 bad:f30always,f30failure,f30cancelled,f30not,f30or,f30wrongid,f30noid,f30emptyid 'after provision, a step on always()/failure()/cancelled() must also require the provision step (by id) to have succeeded' <<'YAML'
on: push
jobs:
  f30always:
    runs-on: x
    steps:
      - id: provision
        run: bash ci/provision-toolchain.sh
      - if: always()
        run: cargo test
  f30failure:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
      - if: failure()
        run: cargo test
  f30cancelled:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
      - if: ${{ cancelled() }}
        run: cargo test
  f30not:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
      - if: ${{ !cancelled() }}
        run: cargo test
  f30or:
    runs-on: x
    steps:
      - id: provision
        run: bash ci/provision-toolchain.sh
      - if: always() || steps.provision.outcome == 'success'
        run: cargo test
  f30wrongid:
    runs-on: x
    steps:
      - id: provision
        run: bash ci/provision-toolchain.sh
      - if: always() && steps.other.outcome == 'success'
        run: cargo test
  f30noid:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
      - if: always() && steps.provision.outcome == 'success'
        run: cargo test
  f30emptyid:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
      - if: always() && steps..outcome == 'success'
        run: cargo test
YAML
p14_fx F31 ok 'after provision, the guarded form (also inside ${{ }}) is accepted' <<'YAML'
on: push
jobs:
  f31:
    runs-on: x
    steps:
      - id: prov
        run: bash ci/provision-toolchain.sh
      - if: always() && steps.prov.outcome == 'success'
        run: cargo test
      - if: ${{ always() && steps.prov.outcome == 'success' }}
        run: cargo test
      - if: ${{ ALWAYS()   &&  Steps.Prov.Outcome == 'SUCCESS' }}
        run: cargo test
YAML
# Round 3 (B-I2 / A-I1): after provision an if: is absent or the guarded form; there is no
# status-function heuristic, so every other condition is BAD (B N01-N03, A `!Cancelled()`).
p14_fx F34 bad:n01,n01b,n02,n03,cancelcap,plain,empty,quoted,wrapjoin 'after provision any if: other than the guarded form is BAD (case-folded; B N01-N03)' <<'YAML'
on: push
jobs:
  n01:
    runs-on: x
    steps:
      - id: provision
        run: bash ci/provision-toolchain.sh
      - if: success() || true
        run: cargo test
  n01b:
    runs-on: x
    steps:
      - id: provision
        run: bash ci/provision-toolchain.sh
      - if: ${{ success() || true }}
        run: cargo test
  n02:
    runs-on: x
    steps:
      - id: provision
        run: bash ci/provision-toolchain.sh
      - if: Always()
        run: cargo test
  n03:
    runs-on: x
    steps:
      - id: provision
        run: bash ci/provision-toolchain.sh
      - if: ${{ ALWAYS() }}
        run: cargo test
  cancelcap:
    runs-on: x
    steps:
      - id: provision
        run: bash ci/provision-toolchain.sh
      - if: ${{ !Cancelled() }}
        run: cargo test
  plain:
    runs-on: x
    steps:
      - id: provision
        run: bash ci/provision-toolchain.sh
      - if: github.event_name == 'push'
        run: cargo test
  empty:
    runs-on: x
    steps:
      - id: provision
        run: bash ci/provision-toolchain.sh
      - if:
        run: cargo test
  quoted:
    runs-on: x
    steps:
      - id: provision
        run: bash ci/provision-toolchain.sh
      - if: "always() && steps.provision.outcome == 'success'"
        run: cargo test
  wrapjoin:
    runs-on: x
    steps:
      - id: provision
        run: bash ci/provision-toolchain.sh
      - if: ${{ always() }} && ${{ steps.provision.outcome == 'success' }}
        run: cargo test
YAML
# Round 3 (B-I1): bytes are checked before any parsing. Every byte outside printable ASCII and
# LF is refused unless it is part of a P14_UTF8_OK sequence (B N05 lone CR, N06 NEL, N07 LS).
p14_b() {  # <id> <printf format of the line that carries the byte, inserted after the checkout>
  printf "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/checkout@$P14_SHA\n$2\n      - run: bash ci/provision-toolchain.sh\n" > "$SCRATCH/p14-byte.yml"
  p14_fx "$1" E58 "byte check: $1" < "$SCRATCH/p14-byte.yml"
}
p14_b N05-cr '        name: c\r      - run: cargo build'
p14_b N06-nel '        name: c\302\205      - run: cargo build'
p14_b N07-ls '        name: c\342\200\250      - run: cargo build'
p14_b ps '        name: c\342\200\251      - run: cargo build'
p14_b latin1 '        name: caf\351'
p14_b utf8-e-acute '        name: caf\303\251'
p14_b part-of-dash '        name: a\342\200'
p14_b dash-then-junk '        name: a\342\200\224\302'
p14_b vt '        name: a\013b'
p14_b del '        name: a\177b'
p14_b comment-nel '      # a comment\302\205      - run: cargo build'
printf 'on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - name: a\000\n        run: bash ci/provision-toolchain.sh\n' > "$SCRATCH/p14-nul.yml"
p14_fx N-nul E60 'a NUL byte' < "$SCRATCH/p14-nul.yml"
printf '# an em dash \342\200\224, an arrow \342\206\222, \342\211\245, \342\200\246 and \340\270\231\340\270\270\340\270\224\non: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - name: build \342\200\224 all\n        run: bash ci/provision-toolchain.sh\n' > "$SCRATCH/p14-u8ok.yml"
p14_fx F35 ok 'the non-ASCII sequences the workflows use (P14_UTF8_OK) are accepted' < "$SCRATCH/p14-u8ok.yml"
# Round 3 (B-I1): a value opening a flow collection is one of P14_FLOW_OK_LINES or refused
# (B N04, N12: a quote inside a flow collection that YAML reads across lines).
p14_fx N04 E09 'a flow mapping holding an unclosed quote (B N04)' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - uses: actions/checkout@@SHA@
        with:
          ref: {a: "x }
      - run: bash ci/provision-toolchain.sh
      - run: echo z"}
      - run: cargo build
YAML
p14_fx N12 E09 'a flow sequence holding an unclosed quote (B N12)' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - uses: actions/checkout@@SHA@
        with:
          ref: ["x ]
      - run: bash ci/provision-toolchain.sh
      - run: echo z"]
      - run: cargo build
YAML
p14_fx E09-closed E09 'a closed flow collection that is not an exact listed line' <<'YAML'
on:
  push:
    branches: [dev]
jobs:
  a:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E09-item E09 'a flow collection as a list item' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    strategy:
      matrix:
        os:
          - [a, b]
    steps:
      - run: bash ci/provision-toolchain.sh
YAML
# Round 3 (B-M1): only the checkout sha the workflows pin; another 40-hex sha is BAD (B A19).
# (B-L1): a checkout with: block scalar ends at its key's column, so a sibling input after it
# is still an input (repository: is not allowed).
p14_fx F36 bad:othersha,otheraction,bsedge 'the checkout is actions/checkout at the pinned sha; a block scalar does not hide a sibling input' <<'YAML'
on: push
jobs:
  otheraction:
    runs-on: x
    steps:
      - uses: someone/checkout@@SHA@
      - run: bash ci/provision-toolchain.sh
  othersha:
    runs-on: x
    steps:
      - uses: actions/checkout@0000000000000000000000000000000000000bad
      - run: bash ci/provision-toolchain.sh
  bsedge:
    runs-on: x
    steps:
      - uses: actions/checkout@@SHA@
        with:
          ref: |
            main
          repository: someone/else
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx F32 bad:lint 'an exempt job that names cargo is BAD' 'workflow.yml:lint' <<'YAML'
on: push
jobs:
  lint:
    runs-on: x
    steps:
      - run: cargo fmt --check
  build:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
YAML
mkdir -p "$P14TREE/F33"
printf 'on: push\njobs:\n  good:\n    runs-on: x\n    steps:\n      - run: bash ci/provision-toolchain.sh\n' > "$P14TREE/F33/a.yml"
P14_FX_FILE=b.yaml p14_fx F33 bad:f33 'a *.yaml workflow is scanned too' <<'YAML'
on: push
jobs:
  f33:
    runs-on: x
    steps:
      - run: cargo build
YAML
# --- refusals: one fixture per Enn, asserted by code ---
# E61 (round 3, A-M3): a dot-file, or a .yml/.yaml name in another case, next to a good a.yml
# is refused, not skipped.
for p14_dot in .x.yml .x.yaml X.YML b.Yaml; do
  mkdir -p "$P14TREE/E61$p14_dot"
  printf 'on: push\njobs:\n  good:\n    runs-on: x\n    steps:\n      - run: bash ci/provision-toolchain.sh\n' > "$P14TREE/E61$p14_dot/a.yml"
  P14_FX_FILE=$p14_dot p14_fx "E61$p14_dot" E61 "a workflow-dir entry named $p14_dot" <<'YAML'
on: push
jobs:
  hidden:
    runs-on: x
    steps:
      - run: cargo build
YAML
done
p14_fx E01 E01 'a second YAML document' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
---
on: push
YAML
p14_fx E58-tab E58 'a tab in indentation (refused as a byte, before parsing)' < <(printf 'on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: bash ci/provision-toolchain.sh\n\t  - run: cargo build\n')
p14_fx E03 E03 'a bare `-` item' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      -
        run: cargo build
YAML
p14_fx E04 E04 'an explicit `?` key (B A17: the real jobs under `? jobs`)' <<'YAML'
on: push
? jobs
: real:
    runs-on: x
    steps:
      - run: cargo build
YAML
p14_fx E05 E05 'an alias run: value (B G23)' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - run: *cmd
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E06 E06 'a quoted key (B A16 spelling "j\x6fbs")' <<'YAML'
on: push
"j\x6fbs":
  real:
    runs-on: x
    steps:
      - run: cargo build
YAML
p14_fx E07 E07 'a plain run: scalar continued on the next line (it folds into one command)' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - run: echo
          bash ci/provision-toolchain.sh
YAML
p14_fx E08 E08 'a quoted name: spanning column-0 lines that hold a decoy jobs: (B A16)' <<'YAML'
name: "x
jobs:
  decoy:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
"
jobs:
  real:
    runs-on: x
    steps:
      - run: cargo build
YAML
p14_fx E08b E08 'a quoted job name: hiding a provision step (B A22)' <<'YAML'
on: push
jobs:
  a:
    name: "a
    steps:
      - run: bash ci/provision-toolchain.sh
    timeout-minutes: 5"
    steps:
      - uses: actions/checkout@@SHA@
      - run: cargo build
YAML
p14_fx E09 E09 'a flow collection not closed on its line' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    strategy:
      matrix:
        os: [a,
          b]
    steps:
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E10 E10 'a block scalar on a top-level key' <<'YAML'
name: |
  x
on: push
jobs:
  a:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E11 E11 'a top-level defaults: (it changes every run: shell)' <<'YAML'
on: push
defaults:
  run:
    shell: echo {0}
jobs:
  a:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E12 E12 'a duplicate top-level key' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
jobs:
  b:
    runs-on: x
    steps:
      - run: cargo build
YAML
p14_fx E13 E13 'jobs: with an inline value' <<'YAML'
on: push
jobs: x
YAML
p14_fx E14 E14 'a top-level env: with an inline value' <<'YAML'
on: push
env: x
jobs:
  a:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E15 E15 'an env value continued on a deeper line' <<'YAML'
on: push
env:
  A: x
    B: y
jobs:
  a:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E16 E16 'a line between column 0 and the job-id column' <<'YAML'
on: push
jobs:
    a:
        runs-on: x
        steps:
          - run: bash ci/provision-toolchain.sh
  b:
        runs-on: x
YAML
p14_fx E17 E17 'a line between the job-id and job-key columns' <<'YAML'
on: push
jobs:
  a:
      runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E18 E18 'a line between the job-key and step-item columns' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
        - run: bash ci/provision-toolchain.sh
      - run: cargo build
YAML
p14_fx E19 E19 'a line between the step-item and step-key columns' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
       if: false
YAML
p14_fx E20 E20 'a line between the env: key and its entries' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    env:
        A: x
      B: y
    steps:
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E21 E21 'a job id that is not a plain key' <<'YAML'
on: push
jobs:
  a.b:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E22 E22 'a duplicate job id' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
  a:
    runs-on: x
    steps:
      - run: cargo build
YAML
p14_fx E23 E23 'a job-level defaults: (and uses:, container:, ...)' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    defaults:
      run:
        shell: cat {0}
    steps:
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E24 E24 'a duplicate job key (B A15: steps: twice)' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
    steps:
      - run: cargo build
YAML
p14_fx E25 E25 'a flow-mapping step' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
      - {run: cargo build}
YAML
p14_fx E26 E26 'a list item at the step-key column' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
        - x
YAML
p14_fx E27 E27 'an unknown step key' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
        bogus: 1
YAML
p14_fx E28 E28 'a duplicate step key (B G21: two run: keys)' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - run: cargo build
        run: bash ci/provision-toolchain.sh
YAML
p14_fx E29 E29 'a step with neither run: nor uses:' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - name: nothing
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E30 E30 'run: with no value on its line' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - run:
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E31 E31 'a quoted run: with escapes (B G24)' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - run: "c\x61rgo build"
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E32 E32 'an env entry that is not a plain NAME' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    env:
      A-B: x
    steps:
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E33 E33 'a duplicate env key' <<'YAML'
on: push
env:
  A: x
  A: y
jobs:
  a:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
YAML
# Env entries, each alone, at the workflow, job or step level.
p14_risky=0
# Round 3: names are a closed allowlist, so a name not on P14_ENV_NAMES is E34 whatever it is
# (B N08 CDPATH, N09 Path, N10 rustup_toolchain), and an allowed pinned name with another value
# is E59.
for p14_kv in 'E34 top BASH_ENV: scripts/ci-test.sh' 'E34 job ENV: x' 'E34 step BASH_FUNC_x: x' \
  'E34 top SHELLOPTS: x' 'E34 job BASHOPTS: x' 'E59 top PATH: /tmp/evil:/usr/bin' 'E34 job LD_PRELOAD: x' \
  'E34 step RUSTUP_TOOLCHAIN: stable' 'E34 job RUSTC_WRAPPER: x' 'E34 top CARGO_HOME: x' \
  'E34 step GITHUB_ACTIONS: "false"' 'E34 job CDPATH: attacker' 'E34 job Path: D:\evil' \
  'E34 step rustup_toolchain: stable' 'E34 top Test: x' 'E34 job NOT_LISTED: x' \
  'E59 job CARGO_TERM_COLOR: always' 'E59 step PATH: "/usr/local/bin:/usr/bin:/bin:/usr/sbin"'; do
  p14_risky=$((p14_risky + 1))
  p14_want=${p14_kv%% *}; p14_kv=${p14_kv#* }
  p14_lvl=${p14_kv%% *}; p14_kv=${p14_kv#* }
  case "$p14_lvl" in  # into a file first: piped, p14_fx would run in a subshell
    top) printf 'on: push\nenv:\n  %s\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: bash ci/provision-toolchain.sh\n' "$p14_kv" ;;
    job) printf 'on: push\njobs:\n  a:\n    runs-on: x\n    env:\n      %s\n    steps:\n      - run: bash ci/provision-toolchain.sh\n' "$p14_kv" ;;
    step) printf 'on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: bash ci/provision-toolchain.sh\n      - run: cargo build\n        env:\n          %s\n' "$p14_kv" ;;
  esac > "$SCRATCH/p14-risky.yml"
  p14_fx "env-$p14_risky" "$p14_want" "env $p14_lvl-level ${p14_kv%%:*}" < "$SCRATCH/p14-risky.yml"
done
p14_fx E35 E35 'a workflow with no jobs:' <<'YAML'
name: x
on: push
YAML
p14_fx E36 E36 'a job with no steps:' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
  b:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E37 E37 'an exempt job that provisions (the exemption is stale)' 'workflow.yml:a' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E38 E38 'an exemption that names no job' 'workflow.yml:gone' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E39 E39 'an empty workflow file' < /dev/null
CASES=$((CASES + 1))
mkdir -p "$P14TREE/E40"
p14_out=$(p14_check_dir "$P14TREE/E40" '') && p14_rc=0 || p14_rc=$?
if [ "$p14_rc" -ne 0 ] && grep -q ': E40 ' <<<"$p14_out"; then pass "P14-E40: E40 a directory with no workflow file"
else fail "P14-E40: expected ERR E40: $p14_out"; fi
p14_fx E41 E41 'no provisioned job at all' 'workflow.yml:lint' <<'YAML'
on: push
jobs:
  lint:
    runs-on: x
    steps:
      - run: echo hi
YAML
p14_fx E42 E42 'a with: input that is not a plain key' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - uses: actions/checkout@@SHA@
        with:
          - x
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E43 E43 'an indentless steps: list (items at the job-key column)' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
    - run: bash ci/provision-toolchain.sh
YAML
p14_fx E44 E44 'a block scalar inside a top-level section' <<'YAML'
on:
  workflow_dispatch:
    inputs:
      x:
        description: |
          text
jobs:
  a:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E45 E45 'a block scalar on a job key' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    if: |
      true
    steps:
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E46 E46 'a block scalar under a job key' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    strategy:
      matrix:
        cmd: >
          cargo build
    steps:
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E47 E47 'a block scalar on a step key other than run:' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
      - if: >
          always()
        run: cargo test
YAML
p14_fx E48 E48 'a block scalar env value' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    env:
      A: |
        x
    steps:
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E49 E49 'a malformed block scalar header' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - run: |x
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E50 E50 'an inline steps: sequence (B G34)' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps: x
YAML
p14_fx E51 E51 'a job env: with an inline value' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    env: ${{ fromJSON('{"BASH_ENV":"x"}') }}
    steps:
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E52 E52 'a step with: or env: with an inline value' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - uses: actions/checkout@@SHA@
        with: someone/else
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E53 E53 'the first line under steps: is not a list item' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      run: cargo build
YAML
p14_fx E54 E54 'a line between the with: key and its inputs' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - uses: actions/checkout@@SHA@
        with:
            fetch-depth: 0
          persist-credentials: false
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E55 E55 'a with: input continued on a deeper line' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - uses: actions/checkout@@SHA@
        with:
          fetch-depth: 0
            persist-credentials: false
      - run: bash ci/provision-toolchain.sh
YAML
p14_fx E56 E56 'a step value continued on a deeper line' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - run: bash ci/provision-toolchain.sh
        name: x
          if: false
YAML
p14_fx E57 E57 'a duplicate with: input' <<'YAML'
on: push
jobs:
  a:
    runs-on: x
    steps:
      - uses: actions/checkout@@SHA@
        with:
          ref: main
          ref: evil
      - run: bash ci/provision-toolchain.sh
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
