#!/usr/bin/env bash
# Self-test for tools/release-publish.sh (chela#272): a fake `gh` on PATH, no network.
# The good path must call `gh release create --verify-tag` with the exact 10 files; every
# refusal (bad run, existing release, extra/missing file, checksum mismatch, SHA256SUMS naming
# something else, a failed attestation verify, a bad tag or run id) must publish nothing.
# Pure bash + coreutils. Bash 3.2 compatible.
set -euo pipefail
cd "$(dirname "$0")/.."
SCRIPT=$PWD/tools/release-publish.sh
[ -f "$SCRIPT" ] || { echo "RELEASE-PUBLISH FAIL: $SCRIPT is missing"; exit 1; }

work=$(mktemp -d "${TMPDIR:-/tmp}/rp-test.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin"
LOG=$work/gh.log

# The fake gh. Behaviour comes from FAKE_* variables; every call is logged.
cat > "$work/bin/gh" <<'FAKE'
#!/usr/bin/env bash
echo "gh $*" >> "$FAKE_LOG"
VERSION=${FAKE_VERSION:-1.2.3}
case "$1 $2" in
  "run view") echo "${FAKE_RUN:-release success v$VERSION push}" ;;
  "release view") [ "${FAKE_RELEASE_EXISTS:-0}" = 1 ] && exit 0 || exit 1 ;;
  "run download")
    while [ $# -gt 0 ]; do [ "$1" = -D ] && dir=$2; shift; done
    for t in aarch64-apple-darwin aarch64-unknown-linux-gnu x86_64-apple-darwin x86_64-unknown-linux-gnu; do
      f="chela-$VERSION-$t.tar.gz"
      echo "payload $t" > "$dir/$f"; echo '{}' > "$dir/$f.sigstore.json"
    done
    (cd "$dir" && sha256sum chela-*.tar.gz > SHA256SUMS 2>/dev/null || shasum -a 256 chela-*.tar.gz > SHA256SUMS)
    echo '{}' > "$dir/SHA256SUMS.sigstore.json"
    case "${FAKE_DOWNLOAD:-ok}" in
      extra) echo x > "$dir/extra.txt" ;;
      missing) rm "$dir/chela-$VERSION-x86_64-apple-darwin.tar.gz.sigstore.json" ;;
      badsum) echo tampered > "$dir/chela-$VERSION-aarch64-apple-darwin.tar.gz" ;;
      shortsums) grep -v aarch64-apple "$dir/SHA256SUMS" > "$dir/s" && mv "$dir/s" "$dir/SHA256SUMS" ;;
    esac ;;
  "attestation verify")
    [ "${FAKE_ATTEST:-ok}" = fail ] && exit 1
    case "$*" in *"--source-ref refs/tags/v$VERSION"*) ;; *) exit 1 ;; esac
    case "$*" in *"--signer-workflow gobikom/chela/.github/workflows/release.yml"*) ;; *) exit 1 ;; esac
    case "$*" in *"--bundle "*) ;; *) exit 1 ;; esac ;;
  "release create") : ;;
  *) exit 1 ;;
esac
FAKE
chmod +x "$work/bin/gh"

fails=0
# case <name> <expect: ok|refuse> <env assignments...> -- <script args...>
run_case() {
  local name=$1 expect=$2; shift 2
  : > "$LOG"
  local envs=() rc=0
  while [ "$1" != -- ]; do envs+=("$1"); shift; done; shift
  PATH="$work/bin:$PATH" FAKE_LOG="$LOG" env ${envs[@]+"${envs[@]}"} "$SCRIPT" "$@" >"$work/out" 2>&1 || rc=$?
  local created; created=$(grep -c '^gh release create' "$LOG" || true)
  if [ "$expect" = ok ]; then
    if [ "$rc" -ne 0 ] || [ "$created" -ne 1 ]; then echo "FAIL $name: rc=$rc created=$created"; cat "$work/out"; fails=$((fails+1)); return; fi
  else
    if [ "$rc" -eq 0 ] || [ "$created" -ne 0 ]; then echo "FAIL $name: expected a refusal, rc=$rc created=$created"; fails=$((fails+1)); return; fi
  fi
  echo "ok   $name"
}

run_case "good run publishes" ok -- v1.2.3 42
# The create call carries --verify-tag, the tag, and exactly 10 files.
line=$(grep '^gh release create' "$LOG")
case "$line" in *"--verify-tag"*) ;; *) echo "FAIL create without --verify-tag: $line"; fails=$((fails+1)) ;; esac
n=$(printf '%s\n' "$line" | tr ' ' '\n' | grep -c 'chela-1.2.3-.*tar.gz\|SHA256SUMS' || true)
[ "$n" -eq 10 ] || { echo "FAIL create names $n files, want 10: $line"; fails=$((fails+1)); }
run_case "--draft passes through" ok -- --draft v1.2.3 42
grep -q -- '--draft' "$LOG" || { echo "FAIL --draft not passed"; fails=$((fails+1)); }

run_case "run is another workflow" refuse FAKE_RUN="ci success v1.2.3 push" -- v1.2.3 42
run_case "run failed" refuse FAKE_RUN="release failure v1.2.3 push" -- v1.2.3 42
run_case "run is on another tag" refuse FAKE_RUN="release success v1.2.2 push" -- v1.2.3 42
run_case "release already exists" refuse FAKE_RELEASE_EXISTS=1 -- v1.2.3 42
run_case "extra file in the artifact" refuse FAKE_DOWNLOAD=extra -- v1.2.3 42
run_case "a bundle is missing" refuse FAKE_DOWNLOAD=missing -- v1.2.3 42
run_case "checksum mismatch" refuse FAKE_DOWNLOAD=badsum -- v1.2.3 42
run_case "SHA256SUMS lists too little" refuse FAKE_DOWNLOAD=shortsums -- v1.2.3 42
run_case "attestation verify fails" refuse FAKE_ATTEST=fail -- v1.2.3 42
run_case "bad tag" refuse -- 1.2.3 42
run_case "bad run id" refuse -- v1.2.3 4x2
run_case "missing args" refuse -- v1.2.3

if [ "$fails" -ne 0 ]; then echo "RELEASE-PUBLISH FAIL: $fails case(s)"; exit 1; fi
echo "release-publish self-test: ok"
