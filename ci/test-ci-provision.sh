#!/usr/bin/env bash
# Self-test for scripts/ci-provision.sh (CI-HOSTED).
#
# Invariant: outside GitHub Actions the script changes nothing; on a self-hosted runner (goko)
# it only installs the toolchain pinned by rust-toolchain.toml (fix round 2, review I3); every
# other change is hosted-only; and it never installs a bun whose zip does not match the pinned
# SHA-256. sudo, apt-get, rustup, curl, df, docker, ... are stubs that log every call.
#   P1, P3 no-op: no GITHUB_ACTIONS, and the hosted marker outside Actions, each exit 0 and
#          invoke no tool.
#   P2     self-hosted runner: exactly the pinned toolchain install (`rustup toolchain install
#          <pin> --profile minimal -c rustfmt -c clippy`, never `rustup default`) and the
#          rustc version check; no sudo, apt, sysctl, curl, df, docker, nothing exported.
#   P2b    self-hosted runner with --system (bench.yml on goko): no tool at all.
#   P4-P6  --verify: a matching file passes; a wrong or malformed SHA-256 is refused.
#   P7     hosted end to end over stubs: the toolchain named by rust-toolchain.toml is
#          installed, then a downloaded zip that does not match is refused — nothing is
#          unpacked and no bun is installed.
#   P8     hosted: a rustc that does not report the pinned version fails the job before
#          anything is downloaded.
#   P9     the pins themselves: rust-toolchain.toml names an exact version, and the script
#          carries a 64-hex BUN_SHA256 and an exact BUN_VERSION.
#   P10    hosted --system (bench.yml): apt packages and sysctls only; no toolchain, no bun.
#   P11    an unknown argument is a usage error (exit 2) that changes nothing.
#   P12    hosted, full (fix round 1, the Bus-error link): `df -h /`, then the unused SDKs are
#          removed and docker images pruned, then `df -h /` again, and exactly
#          CARGO_PROFILE_{DEV,TEST}_DEBUG=line-tables-only reach GITHUB_ENV.
#   P13    hosted, full, no GITHUB_ENV: refused before anything is removed.
#   P10 also checks that --system removes nothing and exports nothing.
# Pure bash + coreutils over scratch dirs; no network, no sudo, no cargo.
set -euo pipefail
cd "$(dirname "$0")/.."
SCRIPT="$PWD/scripts/ci-provision.sh"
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
# rustc reports STUB_RUSTC; curl writes a file that is not the pinned bun zip to its -o path.
printf '#!/bin/sh\necho "rustc $*" >> "%s"\necho "$STUB_RUSTC"\n' "$LOG" > "$STUBS/rustc"
cat > "$STUBS/curl" <<EOF
#!/bin/sh
echo "curl \$*" >> "$LOG"
while [ \$# -gt 0 ]; do
  if [ "\$1" = "-o" ]; then printf 'not the bun zip\n' > "\$2"; fi
  shift
done
EOF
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
  OUT=$(env -i PATH="$STUBS:/usr/bin:/bin" HOME="$SCRATCH/home" STUB_RUSTC="rustc 1.98.1 (stub)" \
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
ENVF2="$SCRATCH/github-env-p2"
: > "$ENVF2"
if run P2-self-hosted-toolchain-only 0 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=self-hosted \
  RUNNER_NAME=goko-runner-chela GITHUB_ENV="$ENVF2"; then
  CHAN=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)
  if [ "$(cat "$LOG")" != "rustup toolchain install $CHAN --profile minimal -c rustfmt -c clippy
rustc --version" ]; then fail "P2: calls were not exactly the toolchain install and check: $(cat "$LOG")"
  elif [ -s "$ENVF2" ]; then fail "P2: GITHUB_ENV was written: $(cat "$ENVF2")"
  else pass "P2-self-hosted-toolchain-only: pinned toolchain installed, nothing else"; fi
fi
if run P2b-self-hosted-system 0 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=self-hosted -- --system; then
  if [ -s "$LOG" ]; then fail "P2b: a tool was invoked: $(cat "$LOG")"
  else pass "P2b-self-hosted-system: no tool invoked"; fi
fi
noop P3-marker-outside-actions RUNNER_ENVIRONMENT=github-hosted

# --verify
printf 'payload\n' > "$SCRATCH/file"
GOOD=$(sha256sum "$SCRATCH/file"); GOOD=${GOOD%% *}
CASES=$((CASES + 1))
if bash "$SCRIPT" --verify "$SCRATCH/file" "$GOOD" >/dev/null 2>&1; then pass "P4-verify-match: a matching SHA-256 passes"
else fail "P4-verify-match: a matching SHA-256 was refused"; fi
BAD=$(printf '%064d' 0)
CASES=$((CASES + 1)); rc=0
out=$(bash "$SCRIPT" --verify "$SCRATCH/file" "$BAD" 2>&1) || rc=$?
if [ "$rc" -eq 1 ] && [[ "$out" == "::error::SHA-256 mismatch for "* ]]; then pass "P5-verify-mismatch: refused with one ::error::"
else fail "P5-verify-mismatch: exit $rc: $out"; fi
for bad in '' "${GOOD^^}" "${GOOD:1}" "$GOOD "; do
  CASES=$((CASES + 1)); rc=0
  bash "$SCRIPT" --verify "$SCRATCH/file" "$bad" >/dev/null 2>&1 || rc=$?
  if [ "$rc" -eq 1 ]; then pass "P6-verify-malformed $(printf '%q' "$bad"): refused"
  else fail "P6-verify-malformed $(printf '%q' "$bad"): exit $rc"; fi
done

# P7: hosted, bad download.
CHANNEL=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)
if run P7-hosted-bad-zip 1 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted; then
  if ! grep -qxF "rustup toolchain install $CHANNEL --profile minimal -c rustfmt -c clippy" "$LOG"; then
    fail "P7: the pinned toolchain $CHANNEL was not installed: $(cat "$LOG")"
  elif ! grep -q '^curl .*bun-v[0-9.]*/bun-linux-x64.zip$' "$LOG"; then fail "P7: bun was not downloaded: $(cat "$LOG")"
  elif grep -q '^unzip\|^install ' "$LOG"; then fail "P7: a bad zip was unpacked or installed: $(cat "$LOG")"
  elif [ -e "$SCRATCH/home/.bun" ]; then fail "P7: \$HOME/.bun was created"
  elif ! grep -q '^::error::SHA-256 mismatch' <<<"$OUT"; then fail "P7: no mismatch error: $OUT"
  else pass "P7-hosted-bad-zip: toolchain $CHANNEL installed, bad bun zip refused, nothing unpacked"; fi
fi

# P8: hosted, wrong rustc.
if run P8-hosted-wrong-rustc 1 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted STUB_RUSTC="rustc 1.100.1 (stub)"; then
  if grep -q '^curl ' "$LOG"; then fail "P8: continued past the toolchain check: $(cat "$LOG")"
  elif grep -qF "::error::rustc reports 'rustc 1.100.1 (stub)', expected $CHANNEL" <<<"$OUT"; then pass "P8-hosted-wrong-rustc: refused"
  else fail "P8: wrong message: $OUT"; fi
fi

# P10: hosted --system.
ENVF="$SCRATCH/github-env"
: > "$ENVF"
if run P10-hosted-system 0 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted GITHUB_ENV="$ENVF" -- --system; then
  if ! grep -q '^sudo apt-get install .*bubblewrap.*python3-pytest' "$LOG" ||
    ! grep -qxF 'sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0' "$LOG"; then
    fail "P10: apt packages or sysctl missing: $(cat "$LOG")"
  elif grep -q '^rustup \|^rustc \|^curl ' "$LOG"; then fail "P10: toolchain or bun touched: $(cat "$LOG")"
  elif grep -q '^sudo rm \|^df \|^docker ' "$LOG" || [ -s "$ENVF" ]; then fail "P10: disk cleanup or export under --system: $(cat "$LOG") / $(cat "$ENVF")"
  else pass "P10-hosted-system: apt + sysctl only"; fi
fi

# P12/P13: a bun that is already the pinned version (so no download), then step 5.
mkdir -p "$SCRATCH/home/.bun/bin"
printf '#!/bin/sh\necho 1.3.10\n' > "$SCRATCH/home/.bun/bin/bun"
chmod +x "$SCRATCH/home/.bun/bin/bun"
BUNPATH="$STUBS:$SCRATCH/home/.bun/bin:/usr/bin:/bin"
: > "$ENVF"
if run P12-hosted-disk-and-debuginfo 0 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted GITHUB_ENV="$ENVF" PATH="$BUNPATH"; then
  order=$( (grep -nE '^df -h /$|^sudo rm -rf |^docker image prune -af$' "$LOG" || true) | cut -d: -f2- | tr '\n' '|')
  if [ "$order" != "df -h /|sudo rm -rf /usr/share/dotnet /usr/local/lib/android /opt/ghc /opt/hostedtoolcache/CodeQL|docker image prune -af|df -h /|" ]; then
    fail "P12: cleanup calls or their order: '$order'"
  elif [ "$(cat "$ENVF")" != "CARGO_PROFILE_DEV_DEBUG=line-tables-only
CARGO_PROFILE_TEST_DEBUG=line-tables-only" ]; then fail "P12: GITHUB_ENV holds '$(cat "$ENVF")'"
  else pass "P12-hosted-disk-and-debuginfo: df, SDKs removed, docker pruned, df; line-tables-only exported"; fi
fi
if run P13-hosted-no-github-env 1 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted PATH="$BUNPATH"; then
  if grep -q '^sudo rm \|^docker ' "$LOG"; then fail "P13: removed or pruned without GITHUB_ENV: $(cat "$LOG")"
  elif grep -q '^::error::GITHUB_ENV is unset' <<<"$OUT"; then pass "P13-hosted-no-github-env: refused, nothing removed"
  else fail "P13: wrong message: $OUT"; fi
fi
rm -rf -- "${SCRATCH:?}/home/.bun"

# P11: usage error.
if run P11-bad-arg 2 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted -- --bogus; then
  if [ -s "$LOG" ]; then fail "P11: a tool was invoked: $(cat "$LOG")"
  else pass "P11-bad-arg: usage error, nothing invoked"; fi
fi

# P9: the pins.
CASES=$((CASES + 1))
if [[ "$CHANNEL" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] &&
  grep -qE '^BUN_VERSION=[0-9]+\.[0-9]+\.[0-9]+$' "$SCRIPT" &&
  grep -qE '^BUN_SHA256=[0-9a-f]{64}$' "$SCRIPT"; then
  pass "P9-pins: toolchain $CHANNEL, bun version and SHA-256 are exact"
else fail "P9-pins: rust-toolchain.toml channel '$CHANNEL' or the bun pins are not exact"; fi

echo
if [ "$FAILS" -ne 0 ]; then
  echo "CI-PROVISION-TEST FAILED: $FAILS of $CASES case(s) failed"
  exit 1
fi
echo "CI-PROVISION-TEST ok: $CASES case(s) pass"
