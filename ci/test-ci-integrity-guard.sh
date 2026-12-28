#!/usr/bin/env bash
# Self-test for the CI integrity guard (chela#426). Throwaway commits in a scratch clone; the
# working tree is never touched. Pure bash + git — no third-party module, no jq.
#
# Mirrors test-gate-rules-guard.sh: every rejection asserts on the guard's OUTPUT as well as
# its exit status (a guard that dies for an unrelated reason exits non-zero too).
set -euo pipefail
cd "$(dirname "$0")/.."
REPO=$(pwd)
GATE="$REPO/scripts/ci-integrity-guard.sh"
SCRATCH=$(mktemp -d)
trap 'rm -rf "$SCRATCH"' EXIT

git -c core.hooksPath=/dev/null clone --quiet --no-hardlinks --shared "$REPO" "$SCRATCH/work" \
  || { echo "SELF-TEST FAIL: could not create the scratch clone"; exit 1; }
cd "$SCRATCH/work"
git config user.email selftest@chela.local
git config user.name "chela self-test"
mkdir -p "$SCRATCH/no-hooks"
git config core.hooksPath "$SCRATCH/no-hooks"
BASE=$(git rev-parse HEAD)
CI_DIR='.github/workflows'

commit_on() { # $1 = branch, $2... = files to touch
  git checkout --quiet -b "$1" "$BASE"
  shift
  for f in "$@"; do mkdir -p "$(dirname "$f")"; echo "# self-test" >> "$f"; git add -f -- "$f"; done
  git commit --quiet --no-verify -m "self-test"
}

fail() { echo "SELF-TEST FAIL: $*"; exit 1; }

REJECT_OUT=""
expect_reject() { # $1 = why, $2 = substring that must appear, $3 = head ref (default HEAD)
  local ec=0
  REJECT_OUT=$(env -u HAS_LABEL "$GATE" "$BASE" "${3:-HEAD}" 2>&1) || ec=$?
  [ "$ec" -ne 0 ] || fail "guard allowed: $1"
  [ "$ec" -eq 1 ] || fail "guard rejected ($1) with exit $ec, expected 1 (policy-fail): $REJECT_OUT"
  grep -q 'CI-INTEGRITY-GUARD FAIL' <<<"$REJECT_OUT" || fail "guard rejected ($1) but not for its own reason: $REJECT_OUT"
  grep -qF -- "$2" <<<"$REJECT_OUT" || fail "guard rejected ($1) without naming '$2': $REJECT_OUT"
}
expect_reject_from() { # $1 = base ref, then expect_reject's arguments (head = HEAD)
  local keep=$BASE
  BASE=$1; shift
  expect_reject "$@"
  BASE=$keep
}
expect_ok() { # $1 = why, $2 = base ref (optional), $3 = head ref (default HEAD)
  local out
  out=$(env -u HAS_LABEL "$GATE" "${2:-$BASE}" "${3:-HEAD}" 2>&1) || fail "guard rejected: $1: $out"
  grep -q '^CI-INTEGRITY-GUARD ok:' <<<"$out" || fail "guard passed ($1) without its ok line: $out"
}
# raw_commit [-b <base>] [-d <path>] [-l <path>] [<path>]...: a commit on top of <base> (default
# BASE), built in a private index and never checked out. A bare <path> is added (or rewritten)
# as a file, -d removes a path, -l makes it a symlink. A case-variant name (`Tools/local-gates.sh`)
# cannot be made through the work tree of a case-insensitive checkout — it lands on the
# existing file — so this is how the self-test gets the exact bytes a Linux-made PR would
# carry. Prints the commit id.
raw_commit() {
  local base=$BASE idx="$SCRATCH/raw-index" blob link
  if [ "${1:-}" = -b ]; then base=$2; shift 2; fi
  rm -f "$idx"
  GIT_INDEX_FILE=$idx git read-tree "$base"
  blob=$(echo "# self-test" | git hash-object -w --stdin)
  link=$(printf /nonexistent | git hash-object -w --stdin)
  while [ $# -gt 0 ]; do
    case $1 in
      -d) GIT_INDEX_FILE=$idx git rm -q -r --cached -- "$2"; shift 2 ;;
      -l) GIT_INDEX_FILE=$idx git -c core.ignorecase=false update-index --add --cacheinfo "120000,$link,$2"; shift 2 ;;
      *) GIT_INDEX_FILE=$idx git -c core.ignorecase=false update-index --add --cacheinfo "100644,$blob,$1"; shift ;;
    esac
  done
  git commit-tree "$(GIT_INDEX_FILE=$idx git write-tree)" -p "$base" -m "self-test raw"
}

# 1. No CI change: allowed.
commit_on feat/no-ci crates/chela-transport/src/__cig_a.rs
out=$(HAS_LABEL=false "$GATE" "$BASE" HEAD 2>&1) || fail "guard rejected a PR that never touched CI: $out"
grep -q '^CI-INTEGRITY-GUARD ok: 1 changed file' <<<"$out" || fail "ok line did not report the file count: $out"
expect_ok "an unlabelled PR that never touched CI"

# 2. Workflow change + label: allowed.
commit_on feat/ci-labelled "$CI_DIR/__cig_b.yml"
out=$(HAS_LABEL=true "$GATE" "$BASE" HEAD 2>&1) || fail "guard rejected a labelled CI change: $out"
grep -q '__cig_b.yml' <<<"$out" || fail "guard passed a labelled CI change without naming the file: $out"

# 3. Workflow change, label absent: rejected.
commit_on feat/ci-silent "$CI_DIR/__cig_c.yml"
expect_reject "an unlabelled workflow change" "__cig_c.yml"
grep -q 'ci-change' <<<"$REJECT_OUT" || fail "guard rejected without telling the author which label to add: $REJECT_OUT"

# 4. Only the exact string `true` counts.
for v in false TRUE True yes 1 'true ' ' true' 'true
'; do
  if out=$(HAS_LABEL="$v" "$GATE" "$BASE" HEAD 2>&1); then fail "guard accepted HAS_LABEL='$v' as labelled"; fi
  grep -q 'CI-INTEGRITY-GUARD FAIL' <<<"$out" || fail "HAS_LABEL='$v' was rejected for the wrong reason: $out"
done

# 5. Path precision: look-alikes outside .github/workflows/ must not trigger.
commit_on feat/lookalike docs/.github/workflows/__cig_d.yml .github/actions-old/__cig_d.yml
expect_ok "look-alike paths outside $CI_DIR/"
# But a file nested deeper UNDER .github/workflows/ triggers.
commit_on feat/nested "$CI_DIR/sub/__cig_e.yml"
expect_reject "a workflow file nested one directory deeper" "sub/__cig_e.yml"

# 6. Merge-base diff: a CI change on the BASE branch is not the PR's change.
git checkout --quiet -b base-moved "$BASE"
mkdir -p "$CI_DIR"
echo "# base moved" >> "$CI_DIR/__cig_f.yml"
git add -f -- "$CI_DIR/__cig_f.yml"
git commit --quiet --no-verify -m "base moved"
git checkout --quiet feat/no-ci
expect_ok "a base-branch CI change must not be attributed to the PR" base-moved

# 7. Guarded meta-test files: unlabelled edits rejected.
for own in ci/test-gates-wired.sh ci/test-gate-dependencies.sh scripts/workflow-injection-gate.sh \
           scripts/workflow-ref-write-gate.sh ci/test-workflow-ref-write-gate.sh ci/test-guard-workflow.sh \
           scripts/ci-selftest-scope.sh ci/test-ci-selftest-scope.sh \
           ci/test-runs-on-split.sh scripts/ci-provision.sh scripts/ci-test.sh ci/provision-toolchain.sh \
           ci/refuse-cargo-config.sh \
           scripts/ci-test-parts.sh ci/test-ci-test-parts.sh \
           ci/test-vendored-skills.sh ci/test-release-workflow.sh \
           ci/test-release-publish.sh tools/release-publish.sh ci/test-portability-summary.sh; do
  commit_on "feat/meta-$(basename "$own" | tr -c 'A-Za-z0-9\n' '-')" "$own"
  expect_reject "an unlabelled edit to $own" "$own"
done

# 7a. #164: the toolchain pin (c3.2) and its local readers are guarded too. Unlabelled edit is
# rejected; the same edit with the label passes and names the file.
for own in .githooks/pre-commit tools/local-gates.sh tools/prepush-fast.sh \
           ci/test-prepush-fast.sh ci/test-local-gates.sh ci/test-ci-provision.sh \
           ci/rust-toolchain.version; do  # c3.2: the pin itself
  commit_on "feat/reader-$(basename "$own" | tr -c 'A-Za-z0-9\n' '-')" "$own"
  expect_reject "an unlabelled edit to $own" "$own"
  out=$(HAS_LABEL=true "$GATE" "$BASE" HEAD 2>&1) || fail "guard rejected a labelled edit to $own: $out"
  grep -qF "$own" <<<"$out" || fail "guard passed a labelled edit without naming $own: $out"
done

# 7a2. A newly guarded path deleted, or renamed away, is still a CI change (proves --no-renames).
git checkout --quiet -b feat/reader-delete "$BASE"
git rm --quiet -- tools/local-gates.sh
git commit --quiet --no-verify -m "self-test"
expect_reject "a deleted pin reader" "tools/local-gates.sh"
git checkout --quiet -b feat/reader-rename "$BASE"
git mv tools/prepush-fast.sh tools/prepush-relocated.sh
git commit --quiet --no-verify -m "self-test"
expect_reject "a pin reader renamed away" "tools/prepush-fast.sh"

# 7b. F2: the same toolchain-installer edit with the label passes and names the file.
commit_on feat/meta-provision-labelled ci/provision-toolchain.sh
out=$(HAS_LABEL=true "$GATE" "$BASE" HEAD 2>&1) || fail "guard rejected a labelled edit to ci/provision-toolchain.sh: $out"
grep -qF 'ci/provision-toolchain.sh' <<<"$out" || fail "guard passed a labelled edit without naming ci/provision-toolchain.sh: $out"

# 8. The guard's own files are guarded.
for own in scripts/ci-integrity-guard.sh ci/test-ci-integrity-guard.sh .github/workflows/gate-rules-guard.yml; do
  commit_on "feat/own-$(basename "$own" | tr -c 'A-Za-z0-9\n' '-')" "$own"
  expect_reject "an unlabelled edit to $own" "$own"
done
# Look-alikes of own files are ordinary.
commit_on feat/own-lookalike scripts/ci-integrity-guard.sh.bak docs/scripts/ci-integrity-guard.sh
expect_ok "look-alikes of the guard's own files"

# 8a. #164 c3.3/c4.1: the LOC and vendor-audit gates, their self-tests and the log the audit
# reads are guarded. Unlabelled edit rejected; labelled edit passes and names the file.
for own in scripts/loc-gate.sh scripts/loc-count.py ci/test-loc-gate.sh ci/update-loc-baselines.sh \
           .githooks/update-loc-baselines.sh scripts/vendor-audit.sh ci/test-vendor-audit.sh \
           PATCHES.md patches.d/419-patches-fragments.md patches.d/999-cig-new.md patches.d/sub/__cig_g.md \
           scripts/vendor-blobs-digest.sh ci/test-vendor-ordering-redproof.sh; do
  commit_on "feat/gate-$(tr -c 'A-Za-z0-9\n' '-' <<<"$own")" "$own"
  expect_reject "an unlabelled edit to $own" "$own"
  out=$(HAS_LABEL=true "$GATE" "$BASE" HEAD 2>&1) || fail "guard rejected a labelled edit to $own: $out"
  grep -qF "$own" <<<"$out" || fail "guard passed a labelled edit without naming $own: $out"
done
# A deleted fragment and patches.d/ swapped for a symlink are gate changes too.
git checkout --quiet -b feat/frag-delete "$BASE"
git rm --quiet -- patches.d/419-patches-fragments.md
git commit --quiet --no-verify -m "self-test"
expect_reject "a deleted patches.d fragment" "patches.d/419-patches-fragments.md"
git checkout --quiet -b feat/frag-symlink "$BASE"
git rm -r --quiet -- patches.d
ln -s /nonexistent patches.d
git add -f -- patches.d
git commit --quiet --no-verify -m "self-test"
expect_reject "patches.d replaced by a symlink" "patches.d"
# Look-alikes stay ordinary: a source PR is not a gate PR because of a similar name.
commit_on feat/gate-lookalike docs/patches.d/__cig_h.md crates/chela-tools/PATCHES.md PATCHES.md.bak \
  patches.d.bak/__cig_h.md scripts/loc-gate.sh.orig docs/scripts/vendor-audit.sh
expect_ok "look-alikes of the newly guarded gate files"

# 8a2. #164 (chela#391): every other script a ci.yml run: names is guarded (G16 in
# ci/test-runs-on-split.sh keeps this list complete). Unlabelled edit rejected; labelled edit passes.
for own in ci/test-auth-negative.sh ci/test-bench-branch-check.sh ci/test-bench-separation.sh \
           ci/test-ci-target-dir.sh ci/test-claim-drift.sh ci/test-orchestrate.sh ci/test-plan-mode.sh \
           ci/test-policy-headless-enforcement.sh ci/test-session-dir.sh ci/test-worker-result.sh \
           ci/test-workflow-injection.sh scripts/bench-separation-gate.sh scripts/ci-fetch-upstreams.sh \
           scripts/ci-target-dir.sh scripts/claim-drift-gate.sh scripts/repro-busy-paste.sh \
           ci/stub-chela-orchestrate.sh scripts/bench-branch-check.sh; do
  commit_on "feat/run-$(tr -c 'A-Za-z0-9\n' '-' <<<"$own")" "$own"
  expect_reject "an unlabelled edit to $own" "$own"
  out=$(HAS_LABEL=true "$GATE" "$BASE" HEAD 2>&1) || fail "guard rejected a labelled edit to $own: $out"
  grep -qF "$own" <<<"$out" || fail "guard passed a labelled edit without naming $own: $out"
done

# 8a3. #164 r501.2: CODEOWNERS, in each place GitHub reads it from, is guarded. An edit, a new
# root or docs/ copy, a deletion and a case variant are rejected unlabelled; the edit passes with
# the label. Look-alikes stay ordinary.
for own in .github/CODEOWNERS CODEOWNERS docs/CODEOWNERS; do
  commit_on "feat/owners-$(tr -c 'A-Za-z0-9\n' '-' <<<"$own")" "$own"
  expect_reject "an unlabelled edit to $own" "$own"
  out=$(HAS_LABEL=true "$GATE" "$BASE" HEAD 2>&1) || fail "guard rejected a labelled edit to $own: $out"
  grep -qF "$own" <<<"$out" || fail "guard passed a labelled edit without naming $own: $out"
done
expect_reject "a deleted .github/CODEOWNERS" ".github/CODEOWNERS" "$(raw_commit -d .github/CODEOWNERS)"
expect_reject "a case variant .github/codeowners" ".github/codeowners" "$(raw_commit .github/codeowners)"
git checkout --quiet -b feat/owners-rename "$BASE"
git mv .github/CODEOWNERS .github/OWNERS
git commit --quiet --no-verify -m "self-test"
expect_reject "CODEOWNERS renamed away" ".github/CODEOWNERS"
commit_on feat/owners-lookalike .github/CODEOWNERS.bak crates/chela/CODEOWNERS docs/x/CODEOWNERS
expect_ok "look-alikes of CODEOWNERS"

# 8a4. #164 r550 I1: cargo and rustup configuration at any depth (`.cargo/` and rust-toolchain*):
# a PR-added `[alias] fmt` or `rustc-wrapper` runs PR code. Add (root, nested, case variant, the
# bare `.cargo` as a symlink), modify and rename (within, and out of, the guarded name) are
# rejected unlabelled; a labelled add passes and names the file. Look-alikes stay ordinary.
CARGO_CFG=(.cargo/config.toml .cargo/config crates/chela/.cargo/config.toml rust-toolchain
           rust-toolchain.toml crates/chela/rust-toolchain.toml vendor/x/rust-toolchain)
for own in "${CARGO_CFG[@]}"; do
  head=$(raw_commit "$own")
  expect_reject "an added $own" "$own" "$head"
  out=$(HAS_LABEL=true "$GATE" "$BASE" "$head" 2>&1) || fail "guard rejected a labelled add of $own: $out"
  grep -qF "$own" <<<"$out" || fail "guard passed a labelled add without naming $own: $out"
done
for v in .Cargo/config.toml Crates/X/.CARGO/config Rust-Toolchain.TOML; do
  expect_reject "a case variant $v" "$v" "$(raw_commit "$v")"
done
expect_reject "the bare .cargo as a symlink" ".cargo" "$(raw_commit -l .cargo)"
# modify and rename need a base that already holds the files
cfgbase=$(raw_commit "${CARGO_CFG[@]}")
for own in "${CARGO_CFG[@]}"; do
  git checkout --quiet -B feat/cargo-mod "$cfgbase"
  echo "# modified" >> "$own"; git add -f -- "$own"; git commit --quiet --no-verify -m "self-test"
  expect_reject_from "$cfgbase" "a modified $own" "$own"
  git checkout --quiet -B feat/cargo-mv "$cfgbase"
  git mv "$own" "$(dirname "$own")/moved-away"; git commit --quiet --no-verify -m "self-test"
  expect_reject_from "$cfgbase" "$own renamed away" "$own"
done
git checkout --quiet -B feat/cargo-mv-in "$cfgbase"
git mv crates/chela/rust-toolchain.toml crates/chela/.cargo/x.toml; git commit --quiet --no-verify -m "self-test"
expect_reject_from "$cfgbase" "a file renamed into .cargo/" "crates/chela/.cargo/x.toml"
expect_ok "look-alikes of the cargo configuration" "$BASE" \
  "$(raw_commit docs/cargo/config.toml .cargo-old/config.toml x.cargo/y rust-toolchain.toml.bak \
    docs/rust-toolchain.md crates/a/my-rust-toolchain)"

# 8a5. #164: a local action runs in the job of the workflow that uses it. action.yml / action.yaml at any
# depth and everything under .github/actions/ (the bare directory as a symlink too) need the label.
for own in action.yml action.yaml tools/x/action.yml crates/chela/action.yaml .github/actions/x/action.yml \
           .github/actions/x/run.sh .github/actions/x/Dockerfile .GitHub/Actions/x/run.sh tools/x/Action.YML; do
  head=$(raw_commit "$own")
  expect_reject "an added $own" "$own" "$head"
  out=$(HAS_LABEL=true "$GATE" "$BASE" "$head" 2>&1) || fail "guard rejected a labelled add of $own: $out"
  grep -qF "$own" <<<"$out" || fail "guard passed a labelled add without naming $own: $out"
done
expect_reject "the bare .github/actions as a symlink" ".github/actions" "$(raw_commit -l .github/actions)"
actbase=$(raw_commit tools/x/action.yml)
expect_reject_from "$actbase" "a deleted tools/x/action.yml" "tools/x/action.yml" "$(raw_commit -b "$actbase" -d tools/x/action.yml)"
expect_ok "look-alikes of the local actions" "$BASE" \
  "$(raw_commit docs/action.md tools/x/my-action.yml tools/action.yml.bak tools/action.yml/x .github/actions-old/x docs/.github/actions/x)"

# 8b. #164 c3.1: a case-insensitive checkout (default macOS and Windows) writes a case variant
# onto the guarded file, so every guarded name and prefix matches case-folded. Built with
# raw_commit so the exact bytes reach the guard on any host filesystem.
for v in Tools/local-gates.sh .githooks/Pre-commit .GitHub/workflows/ci.yml .github/Workflows/__cig_i.yml \
         SCRIPTS/CI-INTEGRITY-GUARD.SH Patches.D/__cig_i.md patches.md Scripts/Vendor-Audit.sh Scripts/Loc-Gate.sh; do
  head=$(raw_commit "$v")
  expect_reject "a case variant $v" "$v" "$head"
done
# Round 2: any non-ASCII name counts, whatever it would fold to — no per-character list.
# Covers the APFS folds (U+017F, U+212A, the U+FB02/FB06 ligatures inside `workflows` and
# `test`), NTFS U+0131, a zero-width U+200B suffix, and a non-ASCII name nowhere near a
# guarded path. printf %q escapes the bytes, so assert on an ASCII part of the name.
for v in $'\xc5\xbfcripts/vendor-audit.sh|vendor-audit.sh' $'.githoo\xe2\x84\xaas/pre-commit|pre-commit' \
         $'c\xc4\xb1/test-ci-provision.sh|test-ci-provision.sh' $'ci/te\xef\xac\x86-loc-gate.sh|-loc-gate.sh' \
         $'.github/work\xef\xac\x82ows/x.yml|ows/x.yml' $'scripts/loc-gate.sh\xe2\x80\x8b|scripts/loc-gate.sh' \
         $'crates/chela-tools/src/caf\xc3\xa9.rs|crates/chela-tools/src/caf'; do
  head=$(raw_commit "${v%|*}")
  expect_reject "a non-ASCII alias (${v#*|})" "${v#*|}" "$head"
  grep -qF 'always counts' <<<"$REJECT_OUT" || fail "non-ASCII rejection did not explain the alias rule: $REJECT_OUT"
done
# ...and a component ending in `.` or a space (Win32 drops them), at any position.
for v in 'PATCHES.md.' 'PATCHES.md ' 'tools./local-gates.sh' 'docs /x.md'; do
  head=$(raw_commit "$v")
  expect_reject "a trailing-dot/space alias '$v'" "${v%%[. ]*}" "$head"
done
head=$(raw_commit Docs/Patches.d/__cig_j.md Crates/X/PATCHES.MD docs/.hidden/x.md docs/a.b/c.md)
expect_ok "case-variant look-alikes outside the guarded paths, and dots that are not trailing" "$BASE" "$head"

# 8b2. The bare-directory arm on its own (round 2, B-M1/A-M3). From a base without the
# directory, add it back as a symlink: the diff then names ONLY the bare path, no per-file
# deletions, so nothing but the `"${d%/}"` arm can match. Asserted as its own output line.
for d in patches.d .github/workflows; do
  nodir=$(raw_commit -d "$d")
  head=$(raw_commit -b "$nodir" -l "$d")
  [ "$(git diff --no-renames --name-only "$nodir...$head")" = "$d" ] || fail "fixture: diff for the bare $d is not the bare path alone"
  ec=0; out=$(env -u HAS_LABEL "$GATE" "$nodir" "$head" 2>&1) || ec=$?
  [ "$ec" -eq 1 ] || fail "guard did not reject the bare $d symlink alone (exit $ec): $out"
  grep -qxF -- "    $d" <<<"$out" || fail "guard rejected the bare $d without naming it on its own line: $out"
done

# 8c. One path rule for both guards: fold_path and is_alias_name are byte-identical in the two
# scripts, and both pin LC_ALL=C (the fold and the [:ascii:] class follow the locale otherwise).
fn_src() { sed -n "/^$2() {\$/,/^}\$/p" "$1"; }
for fn in fold_path is_alias_name; do
  a=$(fn_src "$GATE" "$fn"); b=$(fn_src "$REPO/scripts/gate-rules-guard.sh" "$fn")
  [ -n "$a" ] || fail "$fn() not found in scripts/ci-integrity-guard.sh"
  [ "$a" = "$b" ] || fail "$fn() differs between ci-integrity-guard.sh and gate-rules-guard.sh"
done
for g in "$GATE" "$REPO/scripts/gate-rules-guard.sh"; do
  grep -qx 'export LC_ALL=C' "$g" || fail "$g does not pin LC_ALL=C"
done

# 8d. chela#8: loc-budget.toml is append-only for an unlabelled PR. New lines (no table header) pass;
# deleting or editing a line, deleting the file, a type or mode change and a case variant are
# rejected and named; the label lets an edit through; loc-budget.d/ fragments stay open.
LB=loc-budget.toml
LB_ROW=$(grep -n -m1 -E '^[a-z-]+ = [0-9]+$' "$LB" | cut -d: -f1)  # the first crate row
[ -n "$LB_ROW" ] || fail "fixture: no crate row in $LB"
lb_commit() { # $1 = branch, $2 = awk program run over loc-budget.toml (the rewrite of the file)
  git checkout --quiet -B "$1" "$BASE"
  awk -v ROW="$LB_ROW" "$2" "$LB" > "$SCRATCH/lb.new"; cat "$SCRATCH/lb.new" > "$LB"
  git add -f -- "$LB"; git commit --quiet --no-verify -m "self-test"
}
commit_on feat/lb-append "$LB"
expect_ok "a line appended to $LB"
lb_commit feat/lb-insert 'NR == 47 { print "# inserted by the self-test" } { print }'
expect_ok "a line inserted in the middle of $LB"
lb_commit feat/lb-dup-insert 'NR == 47 { print } { print }'
expect_ok "a copy of an existing line inserted next to it (a minimal diff has no deletion)"
# An added table header shadows the rows below it with no deleted line (r613f M1): refused
# unlabelled, whatever the name or indent; a labelled one passes; a plain row append still passes.
lb_commit feat/lb-hdr-budgets 'NR == 46 { print "[budgets]"; print "cig-shadow = 999999" } { print }'
expect_reject "a second [budgets] inserted above the real one" "is a table header"
lb_commit feat/lb-hdr-baseline 'NR == 46 { print "[test_loc_baseline]" } { print }'
expect_reject "a second [test_loc_baseline] inserted above [budgets]" "is a table header"
lb_commit feat/lb-hdr-new '{ print } END { print "  [cig-new-table] # self-test" }'
expect_reject "a new table header appended" "is a table header"
out=$(HAS_LABEL=true "$GATE" "$BASE" HEAD 2>&1) || fail "guard rejected a labelled table header in $LB: $out"
lb_commit feat/lb-row-append '{ print } END { print "cig-new-crate = 10" }'
expect_ok "a row appended to $LB"
lb_commit feat/lb-edit 'NR == ROW { sub(/= [0-9]+/, "= 999999") } { print }'
expect_reject "an edited row of $LB" "$LB"
grep -qF 'append-only' <<<"$REJECT_OUT" || fail "an edited $LB was rejected without the append-only reason: $REJECT_OUT"
lb_commit feat/lb-edit-comment 'NR == 3 { $0 = $0 " (edited)" } { print }'
expect_reject "an edited comment line of $LB" "line 3 of the merge-base is deleted or edited"
lb_commit feat/lb-delete-line 'NR != ROW { print }'
expect_reject "a deleted row of $LB" "line $LB_ROW of the merge-base is deleted or edited"
lb_commit feat/lb-edit-and-append 'NR == ROW { sub(/= [0-9]+/, "= 999999") } { print } END { print "# appended" }'
expect_reject "an edit hidden beside an append" "line $LB_ROW of the merge-base is deleted or edited"
lb_commit feat/lb-crlf 'NR == ROW { $0 = $0 "\r" } { print }'
expect_reject "a CR added to one line" "line $LB_ROW of the merge-base is deleted or edited"
out=$(HAS_LABEL=true "$GATE" "$BASE" HEAD 2>&1) || fail "guard rejected a labelled edit of $LB: $out"
grep -qF "$LB" <<<"$out" || fail "guard passed a labelled edit of $LB without naming it: $out"
# --text: a PR-side attribute that marks the file binary does not turn the count into '-'.
git checkout --quiet -B feat/lb-binary-attr feat/lb-edit
printf '%s -diff\n' "$LB" > .gitattributes; git add -f .gitattributes; git commit --quiet --no-verify -m "self-test"
expect_reject "an edit with a -diff attribute beside it" "line $LB_ROW of the merge-base is deleted or edited"
git checkout --quiet -f -B feat/lb-raw "$BASE"  # raw_commit -d needs a work tree that matches BASE
expect_reject "a deleted $LB" "is not a regular file on both sides" "$(raw_commit -d "$LB")"
expect_reject "$LB swapped for a symlink" "is not a regular file on both sides" "$(raw_commit -l "$LB")"
git checkout --quiet -B feat/lb-exec "$BASE"
git update-index --chmod=+x -- "$LB"; git commit --quiet --no-verify -m "self-test"
expect_reject "$LB made executable" "is not a regular file on both sides"
git checkout --quiet -f -B feat/lb-raw "$BASE"  # the index-only mode change leaves the work tree dirty
for v in Loc-Budget.toml LOC-BUDGET.TOML; do
  expect_reject "a case variant $v" "a case variant of the append-only $LB" "$(raw_commit "$v")"
done
# Judged from the merge-base: a row the BASE branch edited after the PR forked is not the PR's edit.
lb_commit lb-base-moved 'NR == ROW { sub(/= [0-9]+/, "= 1") } { print }'
git checkout --quiet feat/lb-append
expect_ok "a base-branch edit of $LB must not be attributed to the PR" lb-base-moved
# Lines compare as bytes, never as numbers (awk would read 10 and 1e1 as equal).
lb_commit feat/lb-num-base '{ print } END { print "10" }'
lbnum=$(git rev-parse HEAD)
git checkout --quiet -B feat/lb-num "$lbnum"
sed '$ s/^10$/1e1/' "$LB" > "$SCRATCH/lb.new"; cat "$SCRATCH/lb.new" > "$LB"
git add -f -- "$LB"; git commit --quiet --no-verify -m "self-test"
expect_reject_from "$lbnum" "10 edited to 1e1" "is deleted or edited"
# A NUL byte, where awk implementations disagree, fails closed.
git checkout --quiet -B feat/lb-nul "$BASE"
printf 'x\000y\n' >> "$LB"; git add -f -- "$LB"; git commit --quiet --no-verify -m "self-test"
expect_reject "a NUL byte appended to $LB" "holds a NUL byte (head)"
git checkout --quiet -f -B feat/lb-raw "$BASE"
commit_on feat/lb-fragment loc-budget.d/999-cig-fragment.toml loc-budget.d/157-agent-model-route.toml
expect_ok "a new and an edited loc-budget.d fragment"
commit_on feat/lb-lookalike docs/loc-budget.toml loc-budget.toml.bak crates/x/loc-budget.toml
expect_ok "look-alikes of $LB"

# 9. A workflow file renamed out of .github/workflows/ is still a CI change (proves --no-renames).
git checkout --quiet -b feat/rename-out "$BASE"
git mv "$CI_DIR/ci.yml" ci-relocated.yml
git commit --quiet --no-verify -m "self-test"
expect_reject "a workflow file renamed out of $CI_DIR/" "ci.yml"

# 10. A guarded file deleted outright is still a CI change.
git checkout --quiet -b feat/delete-guarded "$BASE"
git rm --quiet -- scripts/workflow-injection-gate.sh
git commit --quiet --no-verify -m "self-test"
expect_reject "a deleted guarded file" "workflow-injection-gate.sh"

# 11. Filenames with non-ASCII and control characters still match.
commit_on feat/non-ascii "$CI_DIR/__cig_règles.yml"
expect_reject "a workflow file with a non-ASCII name" "gles.yml"
commit_on feat/control-char "$CI_DIR/__cig_tab	name.yml"
expect_reject "a workflow file with a tab in its name" "name.yml"

# 12. The workflows directory replaced by a symlink.
git checkout --quiet -b feat/ci-symlink "$BASE"
git rm -r --quiet -- "$CI_DIR"
ln -s /nonexistent "$CI_DIR"
git add -f -- "$CI_DIR"
git commit --quiet --no-verify -m "self-test"
expect_reject "the workflows directory replaced by a symlink" "$CI_DIR"

# 13. Usage errors: missing or empty arguments exit 2.
ec=0; out=$("$GATE" 2>&1) || ec=$?
[ "$ec" -eq 2 ] || fail "no arguments exited $ec, expected 2"
grep -q '^usage: ci-integrity-guard.sh' <<<"$out" || fail "no-argument call did not print the usage line: $out"
ec=0; "$GATE" "$BASE" > /dev/null 2>&1 || ec=$?
[ "$ec" -eq 2 ] || fail "one argument exited $ec, expected 2"
ec=0; "$GATE" "" HEAD > /dev/null 2>&1 || ec=$?
[ "$ec" -eq 2 ] || fail "empty base ref exited $ec, expected 2"
ec=0; "$GATE" "$BASE" "" > /dev/null 2>&1 || ec=$?
[ "$ec" -eq 2 ] || fail "empty head ref exited $ec, expected 2"

# 14. An unresolvable ref exits 1 with its own message and does not evaluate refs as code.
rm -f "$SCRATCH/pwned"
ec=0; out=$("$GATE" "\$(touch $SCRATCH/pwned)" HEAD 2>&1) || ec=$?
[ "$ec" -eq 1 ] || fail "a garbage base ref exited $ec, expected 1: $out"
grep -q 'CI-INTEGRITY-GUARD FAIL: git diff' <<<"$out" || fail "an unresolvable ref was not reported as a diff failure: $out"
[ -e "$SCRATCH/pwned" ] && fail "a ref argument was evaluated as code"

echo "SELF-TEST ok: ci-integrity guard passes clean PRs and labelled CI changes; rejects silent changes to .github/workflows/, meta-tests, the LOC and vendor-audit gates and the patch log (PATCHES.md, patches.d/), any deleted or edited line of loc-budget.toml (append-only), renames out of the guard tree, deletions, C-quotable filenames and edits to its own files (matched whole, case-folded; any non-ASCII or trailing-dot/space name counts); matches only the exact label flag and the exact path prefix; diffs from the merge-base; fails closed on usage (2) and diff (1) errors; treats refs as data"
