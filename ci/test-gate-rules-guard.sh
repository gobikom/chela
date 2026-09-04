#!/usr/bin/env bash
# Self-test for the gate-rules guard (chela#417). Throwaway commits in a scratch clone; the
# working tree is never touched. Pure bash + git — no third-party module, no jq.
#
# Every rejection asserts on the guard's OUTPUT as well as its exit status: a guard that dies
# for an unrelated reason (a broken git call, say) exits non-zero too, and an exit-code-only
# check would score that as "correctly rejected". The message names the reason.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO=$(pwd)
GATE="$REPO/scripts/gate-rules-guard.sh"
SCRATCH=$(mktemp -d)
trap 'rm -rf "$SCRATCH"' EXIT

# No hooks on the clone either: the global core.hooksPath is exactly the surface LIMIT 4 in
# the guard's header is about, and a planted post-checkout hook would run here first.
git -c core.hooksPath=/dev/null clone --quiet --no-hardlinks --shared "$REPO" "$SCRATCH/work" \
  || { echo "SELF-TEST FAIL: could not create the scratch clone (see git's message above)"; exit 1; }
cd "$SCRATCH/work"
git config user.email selftest@chela.local
git config user.name "chela self-test"
# Inherited hook managers (lefthook et al) are not installed in the scratch clone.
mkdir -p "$SCRATCH/no-hooks"
git config core.hooksPath "$SCRATCH/no-hooks"
BASE=$(git rev-parse HEAD)
GATE_DIR='.claude/skills/gate'
RULES_DIR="$GATE_DIR/rules"
# The real rules file, tracked at BASE — needed by the rename and delete cases.
REAL_RULES="$RULES_DIR/chela.yaml"
git cat-file -e "$BASE:$REAL_RULES" || { echo "SELF-TEST FAIL: $REAL_RULES is not tracked at BASE; the rename/delete cases need it"; exit 1; }

# `.claude/` is gitignored in this repo — the real rules files are force-added, so the
# fixtures must be too, or every "rules changed" case below silently becomes "no change".
commit_on() { # $1 = branch, $2... = files to touch
  git checkout --quiet -b "$1" "$BASE"
  shift
  for f in "$@"; do mkdir -p "$(dirname "$f")"; echo "# self-test" >> "$f"; git add -f -- "$f"; done
  git commit --quiet --no-verify -m "self-test"
}

fail() { echo "SELF-TEST FAIL: $*"; exit 1; }

# Runs the guard unlabelled and asserts it REJECTED for the guard's own reason, naming $2.
# Leaves the output in REJECT_OUT for any further assertion, so a case never re-runs the
# guard just to look at the text again.
REJECT_OUT=""
expect_reject() { # $1 = why (for the message), $2 = substring that must appear in the output
  if REJECT_OUT=$(env -u HAS_LABEL "$GATE" "$BASE" HEAD 2>&1); then fail "guard allowed: $1"; fi
  grep -q 'GATE-RULES-GUARD FAIL' <<<"$REJECT_OUT" || fail "guard rejected ($1) but not for its own reason: $REJECT_OUT"
  grep -qF -- "$2" <<<"$REJECT_OUT" || fail "guard rejected ($1) without naming '$2': $REJECT_OUT"
}
# Runs the guard unlabelled against $2 (default: BASE) and asserts it PASSED for the guard's
# own reason — the `ok:` line — not merely that it exited 0.
expect_ok() { # $1 = why (for the message), $2 = base ref (optional)
  local out
  out=$(env -u HAS_LABEL "$GATE" "${2:-$BASE}" HEAD 2>&1) || fail "guard rejected: $1: $out"
  grep -q '^GATE-RULES-GUARD ok:' <<<"$out" || fail "guard passed ($1) without its ok line: $out"
}

# 1. No rules change: allowed, with or without the label, and the ok line says how many files
#    it looked at (a vacuous "ok" over zero files would read differently).
commit_on feat/no-rules crates/chela-transport/src/__grg_a.rs
out=$(HAS_LABEL=false "$GATE" "$BASE" HEAD 2>&1) || fail "guard rejected a PR that never touched the rules: $out"
grep -q '^GATE-RULES-GUARD ok: 1 changed file' <<<"$out" || fail "ok line did not report the file count: $out"
expect_ok "an unlabelled PR that never touched the gate"

# 2. Rules change + label: allowed, and the changed file is named in the output.
commit_on feat/rules-labelled "$RULES_DIR/__grg_b.yaml"
out=$(HAS_LABEL=true "$GATE" "$BASE" HEAD 2>&1) || fail "guard rejected a labelled rules change: $out"
grep -q '__grg_b.yaml' <<<"$out" || fail "guard passed a labelled rules change without naming the file: $out"

# 3. Rules change, label absent: rejected, for its own reason, naming the file and the label.
commit_on feat/rules-silent "$RULES_DIR/__grg_c.yaml"
expect_reject "an unlabelled rules change" "__grg_c.yaml"
grep -q 'gate-rules-change' <<<"$REJECT_OUT" || fail "guard rejected without telling the author which label to add: $REJECT_OUT"

# 4. Only the exact string `true` counts. The workflow derives the flag from a live label
#    lookup; anything else is a wiring mistake, and a wiring mistake must fail closed.
#    (Still on feat/rules-silent, which has a rules change.)
for v in false TRUE True yes 1 'true ' ' true' 'true
'; do
  if out=$(HAS_LABEL="$v" "$GATE" "$BASE" HEAD 2>&1); then fail "guard accepted HAS_LABEL='$v' as labelled"; fi
  grep -q 'GATE-RULES-GUARD FAIL' <<<"$out" || fail "HAS_LABEL='$v' was rejected for the wrong reason: $out"
done

# 5. Path precision: the prefix match is anchored and literal. Neither a look-alike directory
#    next to the gate skill nor the same path nested under another directory may trigger the
#    guard, while a file nested deeper under it must. The whole skill is guarded, not only
#    rules/: the loader in scripts/ decides which rules file applies and what it reports, so
#    an unlabelled edit there is a gate change too (PR #425 security review).
commit_on feat/lookalike .claude/skills/gate-notes/__grg_d.md "docs/$RULES_DIR/__grg_d.yaml" .claude/skills/other/__grg_d.md
expect_ok "look-alike paths outside $GATE_DIR/"
commit_on feat/nested "$RULES_DIR/sub/__grg_e.yaml"
expect_reject "a rules file nested one directory deeper" "sub/__grg_e.yaml"
commit_on feat/gate-loader "$GATE_DIR/scripts/__grg_loader.ts" "$GATE_DIR/SKILL.md"
expect_reject "an unlabelled edit to the gate loader scripts" "__grg_loader.ts"

# 6. Merge-base diff: a rules change that landed on the BASE branch after the PR branched is
#    not the PR's change and must not be attributed to it.
git checkout --quiet -b base-moved "$BASE"
mkdir -p "$RULES_DIR"
echo "# base moved" >> "$RULES_DIR/__grg_f.yaml"
# Fixture steps are separate statements, not an `&&` chain: under set -e a failing left-hand
# side of `&&` does not abort, and the case would then fail blaming the guard for a commit
# that was never made.
git add -f -- "$RULES_DIR/__grg_f.yaml"
git commit --quiet --no-verify -m "base moved"
# `HEAD` is resolved against whatever this clone has checked out — put it back on the clean
# feature branch before diffing against the moved base.
git checkout --quiet feat/no-rules
expect_ok "a base-branch rules change must not be attributed to the PR (two-dot diff?)" base-moved

# 7. A rules file MOVED out of rules/ is a rules change. Under rename detection the diff lists
#    only the destination, so the removal from rules/ would vanish; --no-renames keeps it.
git checkout --quiet -b feat/rename-out "$BASE"
git mv "$REAL_RULES" chela-relocated.yaml
git commit --quiet --no-verify -m "self-test"
expect_reject "a rules file renamed out of rules/" "chela.yaml"

# 8. A rules file DELETED is a rules change. Pinned so a future --diff-filter that drops D
#    cannot silently exempt deletions.
git checkout --quiet -b feat/delete-rules "$BASE"
git rm --quiet -- "$REAL_RULES"
git commit --quiet --no-verify -m "self-test"
expect_reject "a deleted rules file" "chela.yaml"

# 9. Filenames that git would C-quote must still match: non-ASCII (quoted under the default
#    core.quotepath), a control character, and a newline (both quoted regardless of
#    quotepath). Quoting turns the line into `"..."`, which no longer starts with `.`, and a
#    newline would split one path into two lines — -z closes both.
commit_on feat/non-ascii "$RULES_DIR/__grg_règles.yaml"
expect_reject "a rules file with a non-ASCII name" "gles.yaml"
commit_on feat/control-char "$RULES_DIR/__grg_tab	name.yaml"
expect_reject "a rules file with a tab in its name" "name.yaml"
commit_on feat/newline-name "$RULES_DIR/__grg_new
line.yaml"
expect_reject "a rules file with a newline in its name" "line.yaml"

# 10. The guard's own files are guarded: a PR editing the script, its self-test, or its
#     workflow without the label is rejected — the guard cannot be quietly rewritten.
for own in scripts/gate-rules-guard.sh ci/test-gate-rules-guard.sh .github/workflows/gate-rules-guard.yml; do
  commit_on "feat/own-$(basename "$own" | tr -c 'A-Za-z0-9\n' '-')" "$own"
  expect_reject "an unlabelled edit to $own" "$own"
done
#     ...and matched whole: look-alikes next to or below them are ordinary files.
commit_on feat/own-lookalike scripts/gate-rules-guard.sh.bak docs/scripts/gate-rules-guard.sh
expect_ok "look-alikes of the guard's own files"

# 10c. The gate directory turned into a symlink shows up as the bare path `.claude/skills/gate`
#      (no trailing slash) plus a deletion per file. The deletions already trip the guard, so
#      the rejection alone proves nothing about the bare-path arm: the assertion is that the
#      bare path is printed as its OWN line, which only that arm can produce.
git checkout --quiet -b feat/gate-symlink "$BASE"
git rm -r --quiet -- "$GATE_DIR"
ln -s /nonexistent "$GATE_DIR"
git add -f -- "$GATE_DIR"
git commit --quiet --no-verify -m "self-test"
expect_reject "the gate directory replaced by a symlink" "$GATE_DIR"
grep -qxF -- "    $GATE_DIR" <<<"$REJECT_OUT" \
  || fail "guard rejected the symlink swap but never named the bare path $GATE_DIR on its own line (deletions only?): $REJECT_OUT"

# 11. Usage errors: missing or empty arguments exit 2 with the usage line, never pass.
ec=0; out=$("$GATE" 2>&1) || ec=$?
[ "$ec" -eq 2 ] || fail "no arguments exited $ec, expected 2"
grep -q '^usage: gate-rules-guard.sh' <<<"$out" || fail "no-argument call did not print the usage line: $out"
ec=0; "$GATE" "$BASE" > /dev/null 2>&1 || ec=$?
[ "$ec" -eq 2 ] || fail "one argument exited $ec, expected 2"
ec=0; "$GATE" "" HEAD > /dev/null 2>&1 || ec=$?
[ "$ec" -eq 2 ] || fail "empty base ref exited $ec, expected 2"
ec=0; "$GATE" "$BASE" "" > /dev/null 2>&1 || ec=$?
[ "$ec" -eq 2 ] || fail "empty head ref exited $ec, expected 2"

# 12. A diff that cannot be computed is exit 1 with its own message — not a pass, not a bare
#     git error, and not the usage code. Refs are data: a ref that would create a file if
#     evaluated must leave the filesystem untouched.
rm -f "$SCRATCH/pwned"
ec=0; out=$("$GATE" "\$(touch $SCRATCH/pwned)" HEAD 2>&1) || ec=$?
[ "$ec" -eq 1 ] || fail "a garbage base ref exited $ec, expected 1: $out"
grep -q 'GATE-RULES-GUARD FAIL: git diff' <<<"$out" || fail "an unresolvable ref was not reported as a diff failure: $out"
[ -e "$SCRATCH/pwned" ] && fail "a ref argument was evaluated as code"

echo "SELF-TEST ok: gate-rules guard passes clean PRs and labelled gate changes; rejects silent changes to rules/, the loader scripts and SKILL.md, renames out of the gate tree, deletions, C-quotable filenames and edits to its own files (matched whole); matches only the exact label flag and the exact path prefix; diffs from the merge-base; fails closed on usage (2) and diff (1) errors; treats refs as data"
