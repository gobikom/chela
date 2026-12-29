#!/usr/bin/env bash
# Self-test for tools/prepush-fast.sh in a scratch git repo (never the tree): which test step
# it selects for a branch diff (via --dry-run), that it widens, never narrows, when the diff
# cannot be computed, and (with a stub cargo and stub gates) that it stops at the first
# failing step with that step's exit status, and that every cargo step runs under the
# ci/rust-toolchain.version pin unless the caller set RUSTUP_TOOLCHAIN (a malformed pin stops
# it first). Pure bash + git; no third-party module.
set -euo pipefail
cd "$(dirname "$0")/.."
SRC=$(pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1

fails=0
g() { git -C "$WORK/r" -c user.name=t -c user.email=t@t -c commit.gpgsign=false "$@"; }

mkdir -p "$WORK/r/tools" "$WORK/r/crates/a/src" "$WORK/r/crates/b/src" "$WORK/r/docs"
cp "$SRC/tools/prepush-fast.sh" "$WORK/r/tools/prepush-fast.sh"
printf '[package]\nname = "chela-a"\n' > "$WORK/r/crates/a/Cargo.toml"
printf '[package]\nname = "chela-b"\n' > "$WORK/r/crates/b/Cargo.toml"
seq 1 40 > "$WORK/r/crates/a/src/lib.rs"
git -C "$WORK/r" init -q
git -C "$WORK/r" symbolic-ref HEAD refs/heads/main
echo base > "$WORK/r/Cargo.lock"
g add -A && g commit -q -m base

fail() { echo "PREPUSH-FAST-TEST FAIL: $1"; printf '%s\n' "$2"; fails=$((fails + 1)); }
run_case() {  # $1 = id, $2 = base ref, $3 = grep -E pattern that must match, $4 = pattern that must not
  local out
  out=$(cd "$WORK/r" && bash tools/prepush-fast.sh --dry-run --base "$2" 2>&1) || {
    fail "$1: --dry-run exited non-zero" "$out"; return; }
  # Here-strings, not `printf | grep -q`: under pipefail an early grep exit can SIGPIPE printf.
  if ! grep -Eq -e "$3" <<<"$out"; then fail "$1: expected /$3/" "$out"; return; fi
  if [ -n "$4" ] && grep -Eq -e "$4" <<<"$out"; then fail "$1: unexpected /$4/" "$out"; return; fi
  echo "PREPUSH-FAST-TEST ok: $1"
}
branch() {  # $1 = branch name, then "path" args to touch
  local b=$1 p
  shift
  g checkout -q main && g checkout -q -b "$b"
  for p in "$@"; do
    mkdir -p "$WORK/r/$(dirname "$p")"
    # The toolchain pin must stay a valid semver: prepush-fast exports it when unset.
    case "$p" in
      ci/rust-toolchain.version) echo "1.98.1" >> "$WORK/r/$p" ;;
      *) echo "$b" >> "$WORK/r/$p" ;;
    esac
  done
  g add -A && g commit -q -m "$b"
}

# (i) one crate touched -> only that package; the other crate is not named.
branch one crates/a/src/x.rs
run_case "(i) one crate" main 'cargo test --locked -p chela-a$' 'test: cargo test.*(chela-b|--workspace)'
# (i-b) two crates -> both packages, one -p each.
branch two crates/a/src/x.rs crates/b/src/y.rs
run_case "(i-b) two crates" main 'cargo test --locked -p chela-a -p chela-b$' 'test: cargo test.*--workspace'
# (i-c) a file renamed OUT of a crate still names the crate it left.
g checkout -q main && g checkout -q -b mv && g mv crates/a/src/lib.rs docs/lib.rs && g commit -q -m mv
run_case "(i-c) rename out of crate" main 'cargo test --locked -p chela-a$' 'test: cargo test.*--workspace'
# (i-d) a non-ASCII file name (git C-quotes it without -z) is still matched to its crate.
branch uni "crates/b/src/$(printf '\303\251').rs"
run_case "(i-d) non-ASCII path" main 'cargo test --locked -p chela-b$' 'test: cargo test.*--workspace'
# (ii) Cargo.lock -> the whole workspace.
branch lock Cargo.lock crates/a/src/x.rs
run_case "(ii) Cargo.lock" main 'cargo test --locked --workspace$' ' -p '
# (ii-b) build inputs outside crates/ -> the whole workspace.
branch vend vendor/x
run_case "(ii-b) vendor/" main 'cargo test --locked --workspace$' ' -p '
branch cfg .cargo/config.toml
run_case "(ii-c) .cargo/" main 'cargo test --locked --workspace$' ' -p '
# (ii-d) every other root build input, each alone -> the whole workspace.
for f in Cargo.toml rust-toolchain.toml clippy.toml rustfmt.toml; do
  branch "root-$f" "$f"
  run_case "(ii-d) $f" main 'cargo test --locked --workspace$' ' -p '
done
# (ii-g) the toolchain pin and its provisioner are build inputs outside crates/.
branch pin ci/rust-toolchain.version
run_case "(ii-g) ci/rust-toolchain.version" main 'cargo test --locked --workspace$' ' -p '
branch prov ci/provision-toolchain.sh
run_case "(ii-g) ci/provision-toolchain.sh" main 'cargo test --locked --workspace$' ' -p '
# (ii-e) a deleted crate (no manifest left to name its package) -> the whole workspace.
g checkout -q main && g checkout -q -b gone && g rm -r -q crates/b && g commit -q -m gone
run_case "(ii-e) deleted crate" main 'cargo test --locked --workspace$' ' -p '
# (ii-f) a manifest with no parseable name line -> the whole workspace.
g checkout -q main && g checkout -q -b noname
mkdir -p "$WORK/r/crates/c/src"
printf '[package]\nname="chela-c"\n' > "$WORK/r/crates/c/Cargo.toml"
echo x > "$WORK/r/crates/c/src/lib.rs"
g add -A && g commit -q -m noname
run_case "(ii-f) unparseable name" main 'cargo test --locked --workspace$' ' -p '
# (iii) docs only -> no test step at all.
branch docs docs/x.md
run_case "(iii) docs only" main 'PREPUSH-FAST --: test' 'cargo test'
# (iv) the diff cannot be computed (unknown base) -> widen to the workspace and say why.
run_case "(iv) bad base" no-such-ref 'cargo test --locked --workspace$' ' -p '
run_case "(iv-b) bad base reason" no-such-ref 'cannot diff against no-such-ref' ''
# Every case still lists the fixed steps in order.
run_case "(v) tracked .cargo refusal" main 'cargo-config: bash ci/refuse-cargo-config.sh' ''
run_case "(v) fixed steps" main 'fmt: cargo fmt --all --check' ''
run_case "(v) clippy" main 'clippy: cargo clippy --workspace --all-targets --locked -- -D warnings' ''

# (vi) real runs with stubs: a stub cargo on PATH and untracked stub gates. Each stub exits
# with the status named in its env var, so a failing step's own status must come back.
mkdir -p "$WORK/bin" "$WORK/r/scripts" "$WORK/r/ci"
cp "$SRC/ci/refuse-cargo-config.sh" "$WORK/r/ci/"
printf '#!/usr/bin/env bash\necho "stub cargo $1"\n[ "$1" = fmt ] && exit "${STUB_FMT:-0}"\nexit 0\n' > "$WORK/bin/cargo"
printf '#!/usr/bin/env bash\nexit "${STUB_LOC:-0}"\n' > "$WORK/r/scripts/loc-gate.sh"
printf '#!/usr/bin/env bash\nexit 0\n' > "$WORK/r/scripts/vendor-audit.sh"
chmod +x "$WORK/bin/cargo" "$WORK/r/scripts/loc-gate.sh" "$WORK/r/scripts/vendor-audit.sh"
g checkout -q one
real_case() {  # $1 = id, $2 = expected exit, $3 = must-match, $4 = must-not-match, rest = env
  local id=$1 want=$2 must=$3 mustnot=$4 out rc=0
  shift 4
  out=$(cd "$WORK/r" && env PATH="$WORK/bin:$PATH" "$@" bash tools/prepush-fast.sh --base main 2>&1) || rc=$?
  if [ "$rc" -ne "$want" ]; then fail "$id: exit $rc, expected $want" "$out"; return; fi
  if ! grep -Eq -e "$must" <<<"$out"; then fail "$id: expected /$must/" "$out"; return; fi
  if [ -n "$mustnot" ] && grep -Eq -e "$mustnot" <<<"$out"; then fail "$id: unexpected /$mustnot/" "$out"; return; fi
  echo "PREPUSH-FAST-TEST ok: $id"
}
real_case "(vi) fmt fails" 7 'FAIL: fmt .*exit 7' 'loc-gate' STUB_FMT=7
real_case "(vi-b) loc-gate fails" 3 'FAIL: loc-gate .*exit 3' 'clippy' STUB_LOC=3
real_case "(vi-c) all pass" 0 'ok: test ' 'FAIL' STUB_FMT=0
# (vi-d) #545 668-6: a tracked .cargo is refused by name before cargo runs at all.
g checkout -q cfg
real_case "(vi-d) tracked .cargo" 1 'refuse-cargo-config: tracked: \.cargo/config\.toml' 'stub cargo|loc-gate'

# (vii) the toolchain pin (chela#164 b.3): with RUSTUP_TOOLCHAIN unset, every cargo step runs
# under the version in ci/rust-toolchain.version; a caller's RUSTUP_TOOLCHAIN is kept; a
# malformed pin stops the script (exit 2) before any step. A logging cargo stub records the
# RUSTUP_TOOLCHAIN each call saw. `env -u` matters: CI exports RUSTUP_TOOLCHAIN to this step.
mkdir -p "$WORK/pinbin"
printf '#!/usr/bin/env bash\necho "cargo $1 RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN-<unset>}" >> "%s"\n' "$WORK/pin.log" > "$WORK/pinbin/cargo"
chmod +x "$WORK/pinbin/cargo"
PIN_N=0
pin_case() {  # $1 = id, $2 = printf format of the pin bytes, $3 = expected exit, $4 = expected log, rest = env
  local id=$1 fmt=$2 want=$3 log=$4 out rc=0
  shift 4
  g checkout -q one
  PIN_N=$((PIN_N + 1))
  g checkout -q -B "pin-$PIN_N"
  mkdir -p "$WORK/r/ci"
  # shellcheck disable=SC2059 # the format is the case's literal pin bytes
  printf "$fmt" > "$WORK/r/ci/rust-toolchain.version"
  g add ci/rust-toolchain.version && g commit -q -m "pin $id"
  : > "$WORK/pin.log"
  out=$(cd "$WORK/r" && env -u RUSTUP_TOOLCHAIN PATH="$WORK/pinbin:$PATH" "$@" bash tools/prepush-fast.sh --base main 2>&1) || rc=$?
  if [ "$rc" -ne "$want" ]; then fail "$id: exit $rc, expected $want" "$out"; return; fi
  if [ "$(cat "$WORK/pin.log")" != "$log" ]; then fail "$id: cargo calls were not as expected" "$(cat "$WORK/pin.log")"; return; fi
  if [ "$want" -eq 2 ] && ! grep -q 'does not pin an exact version' <<<"$out"; then fail "$id: refused without the pin message" "$out"; return; fi
  echo "PREPUSH-FAST-TEST ok: $id"
}
pin_log() { printf 'cargo fmt RUSTUP_TOOLCHAIN=%s\ncargo clippy RUSTUP_TOOLCHAIN=%s\ncargo test RUSTUP_TOOLCHAIN=%s' "$1" "$1" "$1"; }
pin_case "(vii) pin exported when unset" '1.98.1\n' 0 "$(pin_log 1.98.1)"
pin_case "(vii-b) CRLF pin exported" '1.98.1\r\n' 0 "$(pin_log 1.98.1)"
pin_case "(vii-c) caller's RUSTUP_TOOLCHAIN kept" '1.98.1\n' 0 "$(pin_log 1.97.0)" RUSTUP_TOOLCHAIN=1.97.0
pin_case "(vii-d) malformed pin refused before any step" '1.98\n' 2 ''
pin_case "(vii-e) two-line pin refused before any step" '1.98.1\njunk\n' 2 ''
pin_case "(vii-f) leading-junk pin refused before any step" 'junk\n1.98.1\n' 2 ''
pin_case "(vii-g) prefixed pin refused before any step" 'x1.98.1\n' 2 ''

if [ "$fails" -gt 0 ]; then
  echo "PREPUSH-FAST-TEST FAILED: $fails case(s)"
  exit 1
fi
echo "PREPUSH-FAST-TEST ok: all cases"
