#!/usr/bin/env bash
# Choose the cargo target dir for one gate run (chela#708), and cap its size
# (agent-devops#1347 item 2).
#
# Invariant: a test binary executed by a gate run — a CI runner's job, or a
# tools/local-gates.sh run — was compiled into that run's own target dir. #706 (chela#667)
# set one workflow-level CARGO_TARGET_DIR, so goko-runner-chela, goko-runner-chela-2 and every
# local-gates run on goko shared it, and one ran binaries another had built, with
# env!("CARGO_MANIFEST_DIR") baked to the other checkout (run 38374250347: "path escapes the
# workspace").
#
# Three arms, chosen by GITHUB_ACTIONS and RUNNER_ENVIRONMENT (the runner sets both;
# tools/local-gates.sh never passes them
# through to a step):
#   CI     (self-hosted arm; no workflow in this repo reaches it since ci.yml moved to hosted
#          runners, it stays for a self-hosted runner a fork or operator registers)
#          one persistent dir per runner, $HOME/.cache/chela-ci/$RUNNER_NAME/target, exported
#          to later steps via GITHUB_ENV. Successive jobs on one runner reuse it (the #667
#          incremental cache). An empty or unsafe RUNNER_NAME, or no GITHUB_ENV, fails the job:
#          never a shared fallback. Before the export the dir is capped at
#          CHELA_CI_TARGET_CAP_MB MB (default 16384): incremental dirs first, then the whole dir
#          emptied to a cold build. This cap is the only bound this repo puts on CI disk, and
#          it reaches only the dir of the runner running the job. A dir no runner uses any more
#          (the #706 shared ~/.cache/chela-ci/target, or goko-runner-chela-2/target while that
#          runner is offline) is bounded by nothing here. Host-side cleanup
#          (~/ops/scripts/disk-hygiene.sh, a 20G cap per #922's description) lives outside
#          this repo; nothing here runs or verifies it (chela#708 item 1).
#          Per #708 the dir belongs to this runner alone,
#          and a runner runs one job at a time, so the trim races nothing and needs no
#          busy/idle guessing — strictly safer than the host-side after-the-fact cap. Every
#          path component from $HOME/.cache down to the debug/release levels the trim rm's
#          traverse is link-checked before anything is created, measured or removed.
#   hosted GITHUB_ACTIONS=true and RUNNER_ENVIRONMENT=github-hosted (both set by the runner):
#          $RUNNER_TEMP/target, outside the workspace, exported via GITHUB_ENV. The VM is
#          single-use, so there is no cap and no sccache. Missing, relative or control-byte
#          RUNNER_TEMP/GITHUB_WORKSPACE, a dir inside the workspace, or a symlink fails the job.
#   local  cargo builds into this checkout's own target/. A CARGO_TARGET_DIR that reached the
#          step anyway would be shared with whoever set it, so it is refused, not used. No
#          cap here: this arm never touches the shared cache dirs.
# Every value a log or annotation line names goes through one_line first (chela#925): a CR or
# LF in it would split the annotation and could forge a second workflow command, and any other
# control byte would reach the reader's terminal. Lines are written with printf '%s\n', never
# echo, so a shell option (xpg_echo) cannot turn a visible \n back into a line break.
# Self-test: ci/test-ci-target-dir.sh; the local arm through local-gates is a case in
# ci/test-local-gates.sh.
set -euo pipefail

# $1 on one line, with no control byte left in it: CR and LF become a visible \r / \n, every
# other C0 byte and DEL a visible \xHH, and a C1 control (U+0080..U+009F, UTF-8 C2 80..C2 9F,
# CSI U+009B among them) a visible \u00HH. chela#1014: the bytes are walked as UTF-8 (Unicode
# Table 3-7), so a byte that is not part of a well-formed sequence (a bare 0x9b, an overlong or
# truncated form) becomes a visible \xHH instead of passing raw. Well-formed text, Thai
# included, is kept byte for byte. Byte-wise under LC_ALL=C, so the result is the same whatever
# the caller's locale.
one_line() {
  local LC_ALL=C v=${1-} out='' c b n lo hi k x i=0
  while [ "$i" -lt "${#v}" ]; do
    c=${v:i:1}
    printf -v b '%d' "'$c"
    [ "$b" -lt 0 ] && b=$((b + 256))
    if [ "$b" -lt 128 ]; then
      case $c in
        $'\r') c='\r' ;;
        $'\n') c='\n' ;;
        [[:cntrl:]]) printf -v c '\\x%02x' "$b" ;;
      esac
      out+=$c
      i=$((i + 1))
      continue
    fi
    # Lead byte -> continuation count n and the allowed range of the FIRST continuation byte.
    n=0 lo=128 hi=191
    if [ "$b" -ge 194 ] && [ "$b" -le 223 ]; then n=1
    elif [ "$b" -eq 224 ]; then n=2 lo=160
    elif [ "$b" -eq 237 ]; then n=2 hi=159
    elif [ "$b" -ge 225 ] && [ "$b" -le 239 ]; then n=2
    elif [ "$b" -eq 240 ]; then n=3 lo=144
    elif [ "$b" -eq 244 ]; then n=3 hi=143
    elif [ "$b" -ge 241 ] && [ "$b" -le 243 ]; then n=3
    fi
    k=1
    while [ "$n" -gt 0 ] && [ "$k" -le "$n" ]; do
      printf -v x '%d' "'${v:i+k:1}"
      [ "$x" -lt 0 ] && x=$((x + 256))
      if [ "$k" -gt 1 ]; then lo=128 hi=191; fi
      if [ -z "${v:i+k:1}" ] || [ "$x" -lt "$lo" ] || [ "$x" -gt "$hi" ]; then n=0; fi
      k=$((k + 1))
    done
    if [ "$n" -eq 0 ]; then
      printf -v c '\\x%02x' "$b"
      i=$((i + 1))
    elif [ "$b" -eq 194 ]; then
      printf -v x '%d' "'${v:i+1:1}"
      [ "$x" -lt 0 ] && x=$((x + 256))
      if [ "$x" -le 159 ]; then printf -v c '\\u00%02x' "$x"; else c=${v:i:2}; fi
      i=$((i + 2))
    else
      c=${v:i:n+1}
      i=$((i + n + 1))
    fi
    out+=$c
  done
  printf '%s' "$out"
}

if [ "${GITHUB_ACTIONS:-}" = "true" ] && [ "${RUNNER_ENVIRONMENT:-}" = "github-hosted" ]; then
  # CI-HOSTED: a GitHub-hosted VM is fresh and runs one job, so nothing is shared and there is
  # no cache to cap. Its RUNNER_NAME ("GitHub Actions 2") is not used. The dir is
  # $RUNNER_TEMP/target, which must lie outside the workspace: the claim-drift gate scans
  # every top-level entry of the checkout, so a target dir inside it fails that gate.
  if [ -z "${GITHUB_ENV:-}" ]; then
    printf '%s\n' "::error::GITHUB_ENV is unset; the cargo target dir cannot reach later steps"
    exit 1
  fi
  if [ "$(one_line "$GITHUB_ENV")" != "$GITHUB_ENV" ]; then
    printf '%s\n' "::error::GITHUB_ENV '$(one_line "$GITHUB_ENV")' contains a control character; refusing to write the cargo target dir export through it"
    exit 1
  fi
  temp=${RUNNER_TEMP-}
  ws=${GITHUB_WORKSPACE-}
  if [ "$(one_line "$temp")" != "$temp" ] || [ "$(one_line "$ws")" != "$ws" ]; then
    printf '%s\n' "::error::RUNNER_TEMP '$(one_line "$temp")' or GITHUB_WORKSPACE '$(one_line "$ws")' contains a control character; refusing to build the cargo target dir path from it"
    exit 1
  fi
  if [[ "$temp" != /* ]] || [[ "$ws" != /* ]]; then
    printf '%s\n' "::error::RUNNER_TEMP '$temp' and GITHUB_WORKSPACE '$ws' must both be absolute paths on a GitHub-hosted runner"
    exit 1
  fi
  dir="${temp%/}/target"
  case "$dir/" in
    "${ws%/}/"*)
      printf '%s\n' "::error::cargo target dir $dir is inside the workspace $ws; the claim-drift gate would scan it"
      exit 1 ;;
  esac
  if [ -L "$temp" ] || [ -L "$dir" ]; then
    printf '%s\n' "::error::$dir or its parent is a symlink; refusing to build into it"
    exit 1
  fi
  if ! mkdir -p -- "$dir"; then
    printf '%s\n' "::error::could not create $dir; the cargo target dir cannot be used"
    exit 1
  fi
  if ! printf '%s\n' "CARGO_TARGET_DIR=$dir" >> "$GITHUB_ENV"; then
    printf '%s\n' "::error::could not write CARGO_TARGET_DIR to GITHUB_ENV; later steps cannot receive the cargo target dir"
    exit 1
  fi
  printf '%s\n' "cargo target dir (GitHub-hosted runner): $dir"
elif [ "${GITHUB_ACTIONS:-}" = "true" ]; then
  case "${RUNNER_NAME:-}" in
    '' | . | .. | *[!A-Za-z0-9._-]*)
      printf '%s\n' "::error::RUNNER_NAME '$(one_line "${RUNNER_NAME:-}")' is empty or unsafe; refusing a shared cargo target dir"
      exit 1 ;;
  esac
  if [ -z "${GITHUB_ENV:-}" ]; then
    printf '%s\n' "::error::GITHUB_ENV is unset; the cargo target dir cannot reach later steps"
    exit 1
  fi
  # GITHUB_ENV is a path bash itself names in a redirection error, unescaped: a control byte
  # in it would put a raw line on stderr, so it is refused before any redirection (chela#925).
  if [ "$(one_line "$GITHUB_ENV")" != "$GITHUB_ENV" ]; then
    printf '%s\n' "::error::GITHUB_ENV '$(one_line "$GITHUB_ENV")' contains a control character; refusing to write the cargo target dir export through it"
    exit 1
  fi
  # $HOME is the one path component not validated above, and $dir is logged and written to
  # GITHUB_ENV: a control byte in it would forge a log command or an env line (chela#925).
  if [ "$(one_line "${HOME-}")" != "${HOME-}" ]; then
    printf '%s\n' "::error::HOME '$(one_line "$HOME")' contains a control character; refusing to build the cargo target dir path from it"
    exit 1
  fi
  cache="$HOME/.cache/chela-ci"
  dir="$cache/$RUNNER_NAME/target"
  # `${VAR-16384}` with no colon is deliberate: set-but-empty is a typo, not "use the
  # default", and a typo must fail the job — a cap that silently disables itself would be
  # worse than no cap.
  cap=${CHELA_CI_TARGET_CAP_MB-16384}
  if ! [[ "$cap" =~ ^[1-9][0-9]{0,6}$ ]]; then
    printf '%s\n' "::error::CHELA_CI_TARGET_CAP_MB '$(one_line "$cap")' is not 1..9999999 MB; refusing to run with the cargo target dir unbounded"
    exit 1
  fi
  # Path safety before anything is created, measured or removed: every component the trim
  # rm's traverse, from $HOME/.cache down to the debug/release levels — mkdir -p and rm -rf
  # both follow links, so nothing runs before the whole path is known link-free.
  for p in "$HOME/.cache" "$cache" "$cache/$RUNNER_NAME" "$dir" "$dir/debug" "$dir/release"; do
    if [ -L "$p" ]; then
      printf '%s\n' "::error::$(one_line "$p") is a symlink; refusing to trim the cargo target dir through it"
      exit 1
    fi
  done
  if ! mkdir -p -- "$dir"; then
    printf '%s\n' "::error::could not create $(one_line "$dir"); the cargo target dir cannot be used"
    # chela#708 item 3: say why, on plain lines so the ::error:: above stays the one
    # annotation — the nearest path component that exists, what it is, and its disk. A probe
    # that fails here must not change the exit: it is reported, never fatal.
    # The parent walk is pure parameter expansion: no external command, so nothing in it
    # can fail. It always ends: each step either drops one path component or, when there is
    # no slash left to cut at (chela#1026: a relative $HOME — `${p%/*}` would return $p
    # unchanged, forever), steps to the current directory and stops.
    p=$dir
    while [ "$p" != / ] && [ ! -e "$p" ]; do
      case $p in
        */*) p=${p%/*}; [ -n "$p" ] || p=/ ;;
        *) p=.; break ;;
      esac
    done
    if [ ! -d "$p" ]; then what='exists, not a directory'
    elif [ ! -x "$p" ]; then what='directory, not searchable'
    elif [ ! -w "$p" ]; then what='directory, not writable'
    else what='directory, writable'; fi
    printf '%s\n' "mkdir diagnostics: nearest existing ancestor $(one_line "$p"): $what"
    df_rc=0; df_out=$(df -Pk -- "$p" 2>&1) || df_rc=$?
    if [ "$df_rc" -eq 0 ] && [ -n "$df_out" ]; then
      printf '%s\n' "mkdir diagnostics: disk for $(one_line "$p"): $(one_line "${df_out##*$'\n'}")"
    elif [ -n "$df_out" ]; then
      # chela#1026: the whole message, not its first line — one_line keeps it on this line.
      printf '%s\n' "mkdir diagnostics: disk for $(one_line "$p"): df unavailable (exit $df_rc): $(one_line "$df_out")"
    else
      printf '%s\n' "mkdir diagnostics: disk for $(one_line "$p"): df unavailable (exit $df_rc)"
    fi
    exit 1
  fi
  # du's exit code is part of the measurement: GNU du prints a size AND exits 1 when a
  # subdir is unreadable, so a numeric stdout alone never proves the total. Parameter
  # expansion parses the captured output — a printf|head|cut pipeline can SIGPIPE under
  # pipefail and kill the job with no annotation at all.
  measure() { # $1 = dir; sets M_RC, M_MB (numeric-or-empty), M_REASON (first line, no CR)
    M_RC=0; M_OUT=$(du -sm -- "$1" 2>&1) || M_RC=$?
    M_MB=${M_OUT%%$'\n'*}; M_MB=${M_MB%%$'\t'*}
    M_REASON=${M_OUT%%$'\n'*}; M_REASON=$(one_line "${M_REASON//$'\r'/}")
  }
  measure "$dir"
  if [ "$M_RC" -ne 0 ] || ! [[ "$M_MB" =~ ^[0-9]+$ ]]; then
    # A cache-size probe must not fail the build, but the skip has to be visible in the log.
    printf '%s\n' "::warning::cargo target dir for runner $RUNNER_NAME: size unknown (du exit $M_RC: $M_REASON); not trimmed"
  elif [ "$M_MB" -le "$cap" ]; then
    printf '%s\n' "cargo target dir for runner $RUNNER_NAME: ${M_MB}M (cap ${cap}M)"
  else
    size_mb=$M_MB
    cur=$size_mb
    if [ -e "$dir/debug/incremental" ] || [ -e "$dir/release/incremental" ]; then
      # Cheapest to rebuild first; re-measure before deciding anything more.
      if ! rm -rf -- "$dir/debug/incremental" "$dir/release/incremental"; then
        printf '%s\n' "::error::could not remove $(one_line "$dir") incremental dirs; a partial trim is an unknown state"
        exit 1
      fi
      measure "$dir"
      if [ "$M_RC" -ne 0 ] || ! [[ "$M_MB" =~ ^[0-9]+$ ]]; then
        printf '%s\n' "::warning::cargo target dir for runner $RUNNER_NAME: size unknown after trim (du exit $M_RC: $M_REASON); not trimmed further"
        cur=""
      else
        printf '%s\n' "cargo target dir for runner $RUNNER_NAME: ${size_mb}M > cap ${cap}M; removed incremental -> ${M_MB}M"
        cur=$M_MB
      fi
    fi
    if [ -n "$cur" ] && [ "$cur" -gt "$cap" ]; then
      # Cold build: empty the dir but keep the dir itself, so the export below stays valid.
      if ! find "$dir" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +; then
        printf '%s\n' "::error::could not empty $(one_line "$dir"); a partial trim is an unknown state"
        exit 1
      fi
      measure "$dir"
      if [ "$M_RC" -ne 0 ] || ! [[ "$M_MB" =~ ^[0-9]+$ ]]; then
        printf '%s\n' "::warning::cargo target dir for runner $RUNNER_NAME: size unknown after emptying (du exit $M_RC: $M_REASON)"
      else
        printf '%s\n' "cargo target dir for runner $RUNNER_NAME: ${cur}M > cap ${cap}M; emptied -> ${M_MB}M"
      fi
    fi
  fi
  if ! printf '%s\n' "CARGO_TARGET_DIR=$dir" >> "$GITHUB_ENV"; then
    printf '%s\n' "::error::could not write CARGO_TARGET_DIR to GITHUB_ENV; later steps cannot receive the cargo target dir"
    exit 1
  fi
  printf '%s\n' "cargo target dir for runner $RUNNER_NAME: $dir"
  # agent-devops#1227 (option A): a shared compiler cache, when sccache is installed, so
  # the per-runner target dirs regrow less between trims. Compilation results come from
  # the shared SCCACHE_DIR (set in the runner service env, not here) and the target dir
  # keeps what a run links. Optional by design: no sccache on PATH (fork CI, containers,
  # hosted runners) means the job runs exactly as before. The #708 invariant is untouched:
  # the final test binary is still linked into this run's own target dir.
  if command -v sccache >/dev/null 2>&1; then
    if ! printf '%s\n' "RUSTC_WRAPPER=sccache" >> "$GITHUB_ENV"; then
      printf '%s\n' "::error::could not write RUSTC_WRAPPER to GITHUB_ENV"
      exit 1
    fi
    printf '%s\n' "sccache enabled (shared compiler cache via $(one_line "$(command -v sccache)"))"
  else
    printf '%s\n' "sccache not found; compiling without a shared compiler cache"
  fi
else
  if [ -n "${CARGO_TARGET_DIR:-}" ]; then
    printf '%s\n' "::error::CARGO_TARGET_DIR is set ($(one_line "$CARGO_TARGET_DIR")) outside GitHub Actions; a local gate run builds into its own checkout's target/, never a dir another run can share"
    exit 1
  fi
  printf '%s\n' "cargo target dir (local run, this checkout): $(one_line "$PWD")/target"
fi
