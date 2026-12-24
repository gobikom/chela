#!/usr/bin/env bash
# Self-test for tools/release-publish.sh (chela#272): a fake `gh` on PATH, no network.
# Part 1, the suite: the good path calls `gh release create --verify-tag` with the exact 10
# files and runs exactly 5 `gh attestation verify` calls (4 tarballs + SHA256SUMS), each with
# -R, --bundle, --signer-workflow, --source-ref, --source-digest and --deny-self-hosted-runners,
# and writes release notes whose verify command names the same repo, signer workflow, source
# ref, the tag's commit and --deny-self-hosted-runners (compared exactly, chela#336 L1);
# every refusal (bad run, lightweight tag, tag not at the run's commit, tag not on main,
# existing release, extra/missing/symlinked file, checksum mismatch, SHA256SUMS naming
# something else, a failed attestation on ANY one of the 5 files, a bad tag or run id) must
# publish nothing.
# Part 2, mutations: each check in the script is one line tagged `# chk:<name>`. The suite is
# re-run against a copy with that one line removed (or weakened) and must then FAIL, so a
# check that no test exercises cannot go unnoticed.
# Pure bash + awk + coreutils. Bash 3.2 compatible.
set -euo pipefail
cd "$(dirname "$0")/.."
SCRIPT=$PWD/tools/release-publish.sh
[ -f "$SCRIPT" ] || { echo "RELEASE-PUBLISH FAIL: $SCRIPT is missing"; exit 1; }

work=$(mktemp -d "${TMPDIR:-/tmp}/rp-test.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin"
LOG=$work/gh.log
C=0123456789abcdef0123456789abcdef01234567   # the tag's commit in the fake world

# The fake gh. Behaviour comes from FAKE_* variables; every call is logged.
cat > "$work/bin/gh" <<'FAKE'
#!/usr/bin/env bash
echo "gh $*" >> "$FAKE_LOG"
VERSION=${FAKE_VERSION:-1.2.3}
C=0123456789abcdef0123456789abcdef01234567
case "$1 $2" in
  "run view") echo "${FAKE_RUN:-release success v$VERSION push ${FAKE_HEADSHA:-$C}}" ;;
  "release view") [ "${FAKE_RELEASE_EXISTS:-0}" = 1 ] && exit 0 || exit 1 ;;
  "run download")
    while [ $# -gt 0 ]; do [ "$1" = -D ] && dir=$2; shift; done
    for t in aarch64-apple-darwin aarch64-unknown-linux-gnu x86_64-apple-darwin x86_64-unknown-linux-gnu; do
      f="chela-$VERSION-$t.tar.gz"
      echo "payload $t" > "$dir/$f"; echo '{}' > "$dir/$f.sigstore.json"
    done
    (cd "$dir" && { sha256sum chela-*.tar.gz 2>/dev/null || shasum -a 256 chela-*.tar.gz; } > SHA256SUMS)
    echo '{}' > "$dir/SHA256SUMS.sigstore.json"
    case "${FAKE_DOWNLOAD:-ok}" in
      extra) echo x > "$dir/extra.txt" ;;
      missing) rm "$dir/chela-$VERSION-x86_64-apple-darwin.tar.gz.sigstore.json" ;;
      badsum) echo tampered > "$dir/chela-$VERSION-aarch64-apple-darwin.tar.gz" ;;
      shortsums) grep -v aarch64-apple "$dir/SHA256SUMS" > "$dir/s" && mv "$dir/s" "$dir/SHA256SUMS" ;;
      symlink) rm "$dir/SHA256SUMS.sigstore.json"; echo '{}' > "$dir/real.json"; ln -s real.json "$dir/SHA256SUMS.sigstore.json"; rm "$dir/real.json"; echo '{}' > "$dir/../real.json"; rm "$dir/SHA256SUMS.sigstore.json"; ln -s ../real.json "$dir/SHA256SUMS.sigstore.json" ;;
    esac ;;
  "api repos/"*)
    case "$2" in
      */git/ref/tags/*) echo "${FAKE_TAGOBJ:-tag aaaa}" ;;
      */git/tags/*) echo "${FAKE_TAGTYPE:-commit} ${FAKE_TAGCOMMIT:-$C}" ;;
      */compare/*) echo "${FAKE_COMPARE:-behind}" ;;
      *) exit 1 ;;
    esac ;;
  "attestation verify")
    file=$3
    case "$file" in *"${FAKE_ATTEST_FAIL_ON:-@none@}"*) exit 1 ;; esac
    a="$*"
    case "$a" in *" -R gobikom/chela"*) ;; *) exit 1 ;; esac
    case "$a" in *"--bundle $file.sigstore.json"*) ;; *) exit 1 ;; esac
    case "$a" in *"--source-ref refs/tags/v$VERSION"*) ;; *) exit 1 ;; esac
    case "$a" in *"--signer-workflow gobikom/chela/.github/workflows/release.yml"*) ;; *) exit 1 ;; esac
    case "$a" in *"--source-digest ${FAKE_TAGCOMMIT:-$C}"*) ;; *) exit 1 ;; esac
    case "$a" in *"--deny-self-hosted-runners"*) ;; *) exit 1 ;; esac ;;
  "release create")
    # Keep the notes: the script's temp dir is gone once it exits.
    while [ $# -gt 0 ]; do [ "$1" = --notes-file ] && cp "$2" "$FAKE_LOG.notes"; shift; done ;;
  *) exit 1 ;;
esac
FAKE
chmod +x "$work/bin/gh"

# suite <script> -> number of failing cases in $suite_fails (quiet unless VERBOSE=1)
suite() {
  local script=$1 fails=0 line n
  say() { [ "${VERBOSE:-0}" = 1 ] && echo "$@" || true; }
  # case <name> <ok|refuse> <env...> -- <args...>
  run_case() {
    local name=$1 expect=$2; shift 2
    : > "$LOG"; rm -f "$LOG.notes"
    local envs=() rc=0
    while [ "$1" != -- ]; do envs+=("$1"); shift; done; shift
    PATH="$work/bin:$PATH" FAKE_LOG="$LOG" env ${envs[@]+"${envs[@]}"} "$script" "$@" >"$work/out" 2>&1 || rc=$?
    local created; created=$(grep -c '^gh release create' "$LOG" || true)
    if [ "$expect" = ok ]; then
      if [ "$rc" -ne 0 ] || [ "$created" -ne 1 ]; then say "FAIL $name: rc=$rc created=$created"; [ "${VERBOSE:-0}" = 1 ] && cat "$work/out"; fails=$((fails+1)); [ "${FAILFAST:-0}" = 1 ] && exit 1; return; fi
    else
      if [ "$rc" -eq 0 ] || [ "$created" -ne 0 ]; then say "FAIL $name: expected a refusal, rc=$rc created=$created"; fails=$((fails+1)); [ "${FAILFAST:-0}" = 1 ] && exit 1; return; fi
    fi
    say "ok   $name"
  }
  run_case "good run publishes" ok -- v1.2.3 42
  line=$(grep '^gh release create' "$LOG" || true)
  case "$line" in *"--verify-tag"*) ;; *) say "FAIL create without --verify-tag: $line"; fails=$((fails+1)) ;; esac
  n=$(printf '%s\n' "$line" | tr ' ' '\n' | grep -c 'chela-1.2.3-.*tar.gz\|SHA256SUMS' || true)
  [ "$n" -eq 10 ] || { say "FAIL create names $n files, want 10"; fails=$((fails+1)); }
  n=$(grep -c '^gh attestation verify' "$LOG" || true)
  [ "$n" -eq 5 ] || { say "FAIL $n attestation verify calls, want 5"; fails=$((fails+1)); }
  for f in aarch64-apple-darwin aarch64-unknown-linux-gnu x86_64-apple-darwin x86_64-unknown-linux-gnu; do
    grep -q "^gh attestation verify .*chela-1.2.3-$f.tar.gz " "$LOG" || { say "FAIL no verify call for $f"; fails=$((fails+1)); }
  done
  grep -q '^gh attestation verify .*/SHA256SUMS ' "$LOG" || { say "FAIL no verify call for SHA256SUMS"; fails=$((fails+1)); }
  # The release notes, exactly: the verify command carries every pin of the README's plus the
  # tag's commit (chela#336 L1).
  notes_want="chela 1.2.3 prebuilt binaries for macOS and Linux (arm64 and x86_64).

Verify a download: \`shasum -a 256 -c --ignore-missing SHA256SUMS\`, then
\`gh attestation verify <file> -R gobikom/chela --signer-workflow gobikom/chela/.github/workflows/release.yml --source-ref refs/tags/v1.2.3 --source-digest $C --deny-self-hosted-runners\`. Install steps and the macOS quarantine note are in the README."
  notes_got=$(cat "$LOG.notes" 2>/dev/null || echo "<no notes file>")
  [ "$notes_got" = "$notes_want" ] || { say "FAIL release notes differ:"; say "$notes_got"; fails=$((fails+1)); [ "${FAILFAST:-0}" = 1 ] && exit 1; }
  run_case "--draft passes through" ok -- --draft v1.2.3 42
  grep -q -- '--draft' "$LOG" || { say "FAIL --draft not passed"; fails=$((fails+1)); }

  run_case "run is another workflow" refuse FAKE_RUN="ci success v1.2.3 push $C" -- v1.2.3 42
  run_case "run failed" refuse FAKE_RUN="release failure v1.2.3 push $C" -- v1.2.3 42
  run_case "run is on another tag" refuse FAKE_RUN="release success v1.2.2 push $C" -- v1.2.3 42
  run_case "run has no headSha" refuse FAKE_RUN="release success v1.2.3 push" -- v1.2.3 42
  run_case "tag is lightweight" refuse FAKE_TAGOBJ="commit $C" -- v1.2.3 42
  run_case "tag points elsewhere than the run" refuse FAKE_TAGCOMMIT=ffffffffffffffffffffffffffffffffffffffff -- v1.2.3 42
  run_case "tag object points at a tag, not a commit" refuse FAKE_TAGTYPE=tag -- v1.2.3 42
  run_case "run built another commit" refuse FAKE_HEADSHA=eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee -- v1.2.3 42
  run_case "tag commit not on main (ahead)" refuse FAKE_COMPARE=ahead -- v1.2.3 42
  run_case "tag commit not on main (diverged)" refuse FAKE_COMPARE=diverged -- v1.2.3 42
  run_case "release already exists" refuse FAKE_RELEASE_EXISTS=1 -- v1.2.3 42
  run_case "extra file in the artifact" refuse FAKE_DOWNLOAD=extra -- v1.2.3 42
  run_case "a bundle is missing" refuse FAKE_DOWNLOAD=missing -- v1.2.3 42
  run_case "a bundle is a symlink" refuse FAKE_DOWNLOAD=symlink -- v1.2.3 42
  run_case "checksum mismatch" refuse FAKE_DOWNLOAD=badsum -- v1.2.3 42
  run_case "SHA256SUMS lists too little" refuse FAKE_DOWNLOAD=shortsums -- v1.2.3 42
  # An attestation failing on any ONE of the five files refuses the publish.
  run_case "attestation fails on SHA256SUMS" refuse FAKE_ATTEST_FAIL_ON=SHA256SUMS -- v1.2.3 42
  for t in aarch64-apple-darwin aarch64-unknown-linux-gnu x86_64-apple-darwin x86_64-unknown-linux-gnu; do
    run_case "attestation fails on $t" refuse FAKE_ATTEST_FAIL_ON="-$t.tar.gz" -- v1.2.3 42
  done
  run_case "bad tag" refuse -- 1.2.3 42
  run_case "bad run id" refuse -- v1.2.3 4x2
  run_case "missing args" refuse -- v1.2.3
  suite_fails=$fails
}

VERBOSE=1 suite "$SCRIPT"
if [ "$suite_fails" -ne 0 ]; then echo "RELEASE-PUBLISH FAIL: $suite_fails case(s)"; exit 1; fi

# Part 2: mutations. name|replacement line ("" removes the check).
mutations='tag-annotated|:
tag-commit-type|:
tag-eq-headsha|:
on-main|:
regular-files|:
sums-list|:
sums-check|:
verify-all|verify_files=("${tarballs[@]}")
verify-all|verify_files=("${tarballs[0]}" SHA256SUMS)
verify-all|verify_files=("${tarballs[@]:1}" SHA256SUMS)
verify-repo|:
verify-bundle|:
verify-signer|:
verify-source-ref|:
verify-digest|:
verify-hosted|:
notes-verify|notes_verify="gh attestation verify <file> -R $REPO"
notes-verify|notes_verify="gh attestation verify <file> -R $REPO --signer-workflow $REPO/.github/workflows/release.yml --source-ref refs/tags/$TAG"
notes-verify|notes_verify="gh attestation verify <file> -R $REPO --source-ref refs/tags/$TAG --source-digest $tag_sha"
notes-verify|notes_verify="gh attestation verify <file> -R $REPO --signer-workflow $REPO/.github/workflows/release.yml --source-digest $tag_sha"
notes-verify|notes_verify="gh attestation verify <file> -R $REPO --signer-workflow $REPO/.github/workflows/release.yml --source-ref refs/tags/$TAG --source-digest $tag_sha"'
unset_fail=0
while IFS='|' read -r name repl; do
  [ -n "$name" ] || continue
  grep -q "# chk:$name\$" "$SCRIPT" || { echo "RELEASE-PUBLISH FAIL: no line tagged chk:$name in the script"; exit 1; }
  copy=$work/mutant.sh
  awk -v m="# chk:$name\$" -v r="$repl" '$0 ~ m {print r; next} {print}' "$SCRIPT" > "$copy"
  chmod +x "$copy"
  # fail-fast in a subshell: the first red case is proof enough
  if ( FAILFAST=1 suite "$copy"; [ "$suite_fails" -eq 0 ] ) </dev/null; then
    echo "FAIL mutation: removing/weakening chk:$name ($repl) leaves the suite green"
    unset_fail=$((unset_fail+1))
  else
    echo "ok   mutation chk:$name turns the suite red"
  fi
done <<EOF
$mutations
EOF
[ "$unset_fail" -eq 0 ] || { echo "RELEASE-PUBLISH FAIL: $unset_fail mutation(s) not caught"; exit 1; }

# Part 3 (c1fu1, round 2): the README's `gh attestation verify` command, cut at its closing backtick,
# equals the release notes' command (the line of the script tagged chk:notes-verify) once the
# placeholders are normalised: $REPO -> the script's default repo, $TAG -> v<version>, $tag_sha ->
# <tag-commit-sha>, <file> -> <tarball>. So the flags, their order AND the -R, --signer-workflow,
# --source-ref values all match. Each README mutation below (a dropped flag, a changed repo or signer
# workflow, a reordered pair) must be seen as different, so the comparison itself is tested.
repo_default=$(sed -n 's/^REPO=\${CHELA_REPO:-\([A-Za-z0-9_.\/-]*\)}$/\1/p' "$SCRIPT")
[ -n "$repo_default" ] || { echo "RELEASE-PUBLISH FAIL: cannot read the default REPO of $SCRIPT"; exit 1; }
notes_cmd=$(sed -n 's/^notes_verify="\(.*\)" # chk:notes-verify$/\1/p' "$SCRIPT" \
  | sed -e "s|\$REPO|$repo_default|g" -e 's|\$TAG|v<version>|g' -e 's|\$tag_sha|<tag-commit-sha>|g' -e 's|<file>|<tarball>|g')
readme_cmd() { grep -F 'gh attestation verify <tarball>' "$1" | head -1 | grep -o 'gh attestation verify <tarball>[^`]*'; }
p3=0
[ -n "$notes_cmd" ] || { echo "FAIL README parity: no notes command found in $SCRIPT"; p3=1; }
[ "$(readme_cmd README.md)" = "$notes_cmd" ] \
  || { echo "FAIL README parity: the README command differs from the release notes':"; echo "  README: $(readme_cmd README.md)"; echo "  notes:  $notes_cmd"; p3=1; }
while IFS='|' read -r label from to; do
  [ -n "$label" ] || continue
  sed "/gh attestation verify <tarball>/ s|$from|$to|" README.md > "$work/README.mut"
  if [ "$(readme_cmd "$work/README.mut")" = "$notes_cmd" ]; then
    echo "FAIL README parity mutation: $label is not seen"; p3=1
  else
    echo "ok   README parity mutation: $label is seen"
  fi
done <<MUTS
drop --source-digest|--source-digest <tag-commit-sha> |
drop --deny-self-hosted-runners| --deny-self-hosted-runners|
change the -R repo|-R $repo_default |-R other/repo |
change the signer workflow repo|--signer-workflow $repo_default/|--signer-workflow other/repo/
change the signer workflow file|workflows/release.yml|workflows/other.yml
change the source ref|refs/tags/v<version>|refs/heads/main
change the digest placeholder|<tag-commit-sha>|<sha>
reorder source-ref and source-digest|--source-ref refs/tags/v<version> --source-digest <tag-commit-sha>|--source-digest <tag-commit-sha> --source-ref refs/tags/v<version>
MUTS
[ "$p3" -eq 0 ] || { echo "RELEASE-PUBLISH FAIL: the README attestation command differs from the release notes"; exit 1; }
echo "ok   README attestation command equals the release notes' command"
echo "release-publish self-test: ok"
