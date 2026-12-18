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
#   P13    hosted, full, no GITHUB_ENV: refused before anything is removed.
#   P10 also checks that --system removes nothing and exports nothing.
#   P14    every workflow job that runs cargo has a provision step (scripts/ci-provision.sh or
#          ci/provision-toolchain.sh) before its first cargo step. Textual check over
#          .github/workflows/*.yml (run: lines and multiline run: blocks); it is not a YAML
#          parser and assumes two-space job keys and 6-space step lists, the shape this repo's
#          workflows use.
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
# STUB_RUSTC (a broken rustc that ignores the env) overrides it. curl and wget are logged
# stubs, so any download is seen.
printf '#!/bin/sh\necho "rustc $* RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN:-}" >> "%s"\nif [ -n "$STUB_RUSTC" ]; then echo "$STUB_RUSTC"; else echo "rustc ${RUSTUP_TOOLCHAIN:-unset} (stub)"; fi\n' "$LOG" > "$STUBS/rustc"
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
  order=$( (grep -nE '^df -h /$|^sudo rm -rf |^docker image prune -af$' "$LOG" || true) | cut -d: -f2- | tr '\n' '|')
  if [ "$order" != "df -h /|sudo rm -rf /usr/share/dotnet /usr/local/lib/android /opt/ghc /opt/hostedtoolcache/CodeQL|docker image prune -af|df -h /|" ]; then
    fail "P12: cleanup calls or their order: '$order'"
  elif [ "$(cat "$ENVF")" != "RUSTUP_TOOLCHAIN=$CHANNEL
CARGO_PROFILE_DEV_DEBUG=line-tables-only
CARGO_PROFILE_TEST_DEBUG=line-tables-only" ]; then fail "P12: GITHUB_ENV holds '$(cat "$ENVF")'"
  else pass "P12-hosted-disk-and-debuginfo: df, SDKs removed, docker pruned, df; line-tables-only exported"; fi
fi
if run P13-hosted-no-github-env 1 GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted; then
  if grep -q '^sudo rm \|^docker ' "$LOG"; then fail "P13: removed or pruned without GITHUB_ENV: $(cat "$LOG")"
  elif grep -q '^rustup ' "$LOG"; then fail "P13: installed a toolchain before refusing a missing GITHUB_ENV: $(cat "$LOG")"
  elif grep -q '^::error::GITHUB_ENV is unset' <<<"$OUT"; then pass "P13-hosted-no-github-env: refused before any install or removal"
  else fail "P13: wrong message: $OUT"; fi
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

# P14: every workflow job that runs cargo has a provision step before its first cargo step.
# Textual over .github/workflows/*.yml (see the header for the documented limitation).
CASES=$((CASES + 1))
bad_jobs=$(awk '
  function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
  /^jobs:/ { injobs = 1; next }
  injobs && /^[^ \t]/ { injobs = 0 }
  !injobs { next }
  /^  [A-Za-z0-9_-]+:/ {
    if (job != "" && bad) print FILENAME ":" job
    job = substr($0, 3); sub(/:.*/, "", job); prov = 0; bad = 0; inrun = 0; runindent = -1
    next
  }
  {
    match($0, /^[ \t]*/); indent = RLENGTH
    isrun = 0; txt = ""
    if (inrun) {
      if (trim($0) == "" || indent > runindent) { isrun = 1; txt = $0 }
      else inrun = 0
    }
    if (!isrun && $0 ~ /^[ \t]*run:/) {
      rest = $0; sub(/^[ \t]*run:[ \t]*/, "", rest)
      if (rest ~ /^[|>]/) { inrun = 1; runindent = indent; next }
      txt = rest
    }
    if (txt == "") next
    if (txt ~ /(^|[^A-Za-z0-9_.-])(scripts\/ci-provision\.sh|ci\/provision-toolchain\.sh)([^A-Za-z0-9_.-]|$)/) prov = 1
    if (!prov && txt ~ /(^|[^A-Za-z0-9_-])cargo([^A-Za-z0-9_-]|$)/) bad = 1
  }
  END { if (job != "" && bad) print FILENAME ":" job }
' .github/workflows/*.yml)
if [ -n "$bad_jobs" ]; then
  fail "P14-workflow-provision: cargo step in a job with no provision step before it: $bad_jobs"
else pass "P14-workflow-provision: every workflow job that runs cargo provisions the toolchain first"; fi

echo
if [ "$FAILS" -ne 0 ]; then
  echo "CI-PROVISION-TEST FAILED: $FAILS of $CASES case(s) failed"
  exit 1
fi
echo "CI-PROVISION-TEST ok: $CASES case(s) pass"
