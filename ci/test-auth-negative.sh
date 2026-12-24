#!/usr/bin/env bash
# AC4: with credentials removed or invalid, chela exits 3 with an `error` event, does not
# panic, and puts NO plaintext token in output or logs.
#
# The last clause is the one worth engineering. Asserting "we didn't print a token" by
# reading the code proves nothing; this seeds a SENTINEL token into the credential store and
# then greps every byte the process wrote for it. If redaction regresses anywhere on the
# auth path, the sentinel shows up and this fails.
#
# Runs entirely offline: every case is designed to fail before any network call, so this is
# a deterministic test rather than one that depends on a provider being unreachable.
set -euo pipefail
# #164 round 2 (A-I1): python 3.11+ (CI) keeps the cwd and a script's own directory off
# sys.path, so a PR-planted json.py / yaml.py / re.py cannot replace a module the python in
# this file imports. Not -I: -I also drops PYTHONPATH, which the gate-dependency self-test uses to
# simulate a missing PyYAML, and the user site, where a local PyYAML may live.
export PYTHONSAFEPATH=1
cd "$(dirname "$0")/.."

command -v cargo > /dev/null || {
  echo "AUTH-NEGATIVE FAILED: cargo not on PATH — cannot build the binary under test"
  exit 2
}

SENTINEL="sk-ant-oat01-SENTINEL-DO-NOT-PRINT-8f3a1c"
SCRATCH=$(mktemp -d)
trap 'rm -rf "$SCRATCH"' EXIT

# Pinned model + non-Anthropic provider env vars to unset. Defined ONCE so all
# invocations (run_case + inline cases) stay in sync with ProviderKind's enum
# at crates/chela-providers/src/provider.rs:api_key_env().
AUTH_NEG_MODEL="claude-sonnet-4-20250514"
NON_ANTHROPIC_UNSETS=(-u OPENAI_API_KEY -u GLM_API_KEY -u CHATGPT_CODEX_TOKEN)

echo "AUTH-NEGATIVE: building chela"
cargo build --quiet -p chela
BIN="${CARGO_TARGET_DIR:-$(pwd)/target}/debug/chela"
[ -x "$BIN" ] || {
  echo "AUTH-NEGATIVE FAILED: $BIN not built or not executable (CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-unset, so ./target in this checkout})"
  exit 2
}

FAIL=0
checked=0

# Run chela with a controlled credential environment. Stdout and stderr are captured
# separately, because "no token in output or logs" covers both.
#
# --policy allow-all is pinned explicitly (chela#103 M1a): policy selection is ORTHOGONAL
# to the auth-failure path this test exists to prove — several cases below plant a
# credentials.json (expired/corrupt/unreachable) to exercise auth failure, and M1a's
# auto-detect would otherwise see that file, select `headless`, and hit the M1a hard-error
# path (headless is not implemented yet) instead of the exit-3 auth failure under test. Do
# NOT weaken any assertion below to route around that — pin the policy instead.
run_case() { # $1 = case name, $2 = CHELA_HOME
  local name=$1 home=$2
  local out="$SCRATCH/$name.out" err="$SCRATCH/$name.err" rc=0
  env -u ANTHROPIC_API_KEY -u ANTHROPIC_AUTH_TOKEN \
      "${NON_ANTHROPIC_UNSETS[@]}" \
      CHELA_HOME="$home" \
      CLAUDE_CONFIG_HOME="$SCRATCH/no-claude-store" \
      "$BIN" -p "reply exactly OK" --output-format stream-json --policy allow-all \
      --model "$AUTH_NEG_MODEL" \
      > "$out" 2> "$err" || rc=$?
  printf '%s' "$rc"
}

assert_case() { # $1 = name, $2 = rc, $3 = expected code, $4 = description
  local name=$1 rc=$2 expected_code=$3 desc=$4
  local out="$SCRATCH/$name.out" err="$SCRATCH/$name.err"
  checked=$((checked + 1))

  if [ "$rc" -ne 3 ]; then
    echo "AUTH-NEGATIVE FAIL [$name]: expected exit 3 (provider auth), got $rc"
    FAIL=1
  fi

  # An `error` event must be present and marked fatal.
  if ! grep -q '"type":"error"' "$out"; then
    echo "AUTH-NEGATIVE FAIL [$name]: no error event on stdout"
    sed 's/^/    /' "$out"
    FAIL=1
  elif ! grep -q '"fatal":true' "$out"; then
    echo "AUTH-NEGATIVE FAIL [$name]: error event is not marked fatal"
    FAIL=1
  fi

  # The machine-readable code must say WHAT THE OPERATOR MUST DO. All five exit 3 by design
  # — §7's vocabulary is fixed and exit 3 means "could not establish provider authentication",
  # which covers absent, unusable and unreachable alike. A caller with only the exit code
  # CANNOT tell them apart; that distinction lives here, in `code`, on purpose. So
  # the exit code cannot carry that distinction and the `code` field is the only thing an
  # automated caller can act on. Pinned per case so the two codes cannot silently collapse
  # back into one, which is the defect this replaced.
  local actual_code
  actual_code=$(python3 - "$out" <<'PY'
import json, sys
for line in open(sys.argv[1], encoding="utf-8"):
    line = line.strip()
    if not line:
        continue
    event = json.loads(line)
    if event.get("type") == "error" and event.get("fatal"):
        print(event.get("code", ""))
        break
PY
)
  if [ "$actual_code" != "$expected_code" ]; then
    echo "AUTH-NEGATIVE FAIL [$name]: expected code $expected_code, got ${actual_code:-<none>}"
    FAIL=1
  fi

  # Every stdout line must still be valid NDJSON — an auth failure must not degrade the
  # stream into prose.
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    python3 -c 'import json,sys; json.loads(sys.argv[1])' "$line" 2>/dev/null || {
      echo "AUTH-NEGATIVE FAIL [$name]: stdout line is not valid JSON: $line"
      FAIL=1
    }
  done < "$out"

  # No panic, and no Rust backtrace noise, in either stream.
  if grep -qE "panicked at|RUST_BACKTRACE|note: run with" "$out" "$err"; then
    echo "AUTH-NEGATIVE FAIL [$name]: process panicked"
    grep -nE "panicked at|RUST_BACKTRACE" "$out" "$err" | sed 's/^/    /'
    FAIL=1
  fi

  # THE AC4 CLAUSE: the sentinel must appear nowhere.
  if grep -qF "$SENTINEL" "$out" "$err"; then
    echo "AUTH-NEGATIVE FAIL [$name]: plaintext token leaked into output or logs"
    grep -nF "$SENTINEL" "$out" "$err" | sed 's/^/    /'
    FAIL=1
  fi

  # Nor may any recognisable token prefix appear, in case a future credential shape is not
  # the sentinel we seeded.
  if grep -qE 'sk-ant-[A-Za-z0-9]' "$out" "$err"; then
    echo "AUTH-NEGATIVE FAIL [$name]: an Anthropic-style token appears in output or logs"
    FAIL=1
  fi

  [ "$FAIL" -eq 0 ] && echo "AUTH-NEGATIVE ok:   $desc"
}

# Case 1 — credentials absent entirely.
HOME_EMPTY="$SCRATCH/home-empty"
mkdir -p "$HOME_EMPTY"
rc=$(run_case absent "$HOME_EMPTY")
assert_case absent "$rc" provider_auth "no credential present → exit 3, provider_auth, no token"

# Case 2 — a credential exists in chela's own store and is NOT CONSULTED (chela#103 M4).
#
# WHAT THIS CASE PROVES CHANGED WITH M4, though its assertions did not. It used to prove that
# an EXPIRED credential was read, found unusable, and reported as exit 3 / provider_auth. Since
# M4 removed stored credentials from provider selection, the file is never opened at all and
# the run is simply unauthenticated — which reaches the same code by a different route.
#
# The credential is still seeded EXPIRED and still carries the sentinel, for two reasons: the
# expiry keeps the case hermetic if the removal is ever reverted (a live token would reach the
# network), and the sentinel keeps the leak check fed with something real to find.
HOME_EXPIRED="$SCRATCH/home-expired"
mkdir -p "$HOME_EXPIRED"
cat > "$HOME_EXPIRED/credentials.json" <<JSON
{"oauth":{"accessToken":"$SENTINEL","expiresAt":1,"scopes":["user:inference"]}}
JSON
chmod 600 "$HOME_EXPIRED/credentials.json"
rc=$(run_case expired "$HOME_EXPIRED")
assert_case expired "$rc" provider_auth \
  "a credential in chela's own store is not consulted → exit 3, provider_auth, no token"
# The file must still be there afterwards: not consumed, not rewritten, not deleted.
if ! grep -qF "$SENTINEL" "$HOME_EXPIRED/credentials.json"; then
  echo "AUTH-NEGATIVE FAIL [expired]: the store was modified by a run that must not read it"
  FAIL=1
fi

# Case 3 — a NON-UTF8 credential env var. This is the only offline case that reaches the
# catch-all arm of the auth-error formatter, which is the arm most likely to leak because it
# renders an arbitrary provider error. It is also the exact path where `VarError::NotUnicode`
# used to print the raw variable value (review R2-L1). Cases 1 and 2 hit named arms and
# leave this one unexercised, which a deliberate-leak check proved.
HOME_BADENV="$SCRATCH/home-badenv"
mkdir -p "$HOME_BADENV"
rc=0
env -u ANTHROPIC_AUTH_TOKEN \
    "${NON_ANTHROPIC_UNSETS[@]}" \
    CHELA_HOME="$HOME_BADENV" \
    CLAUDE_CONFIG_HOME="$SCRATCH/no-claude-store" \
    "ANTHROPIC_API_KEY=$(printf '%s\xff' "$SENTINEL")" \
    "$BIN" -p "reply exactly OK" --output-format stream-json --policy allow-all \
    --model "$AUTH_NEG_MODEL" \
    > "$SCRATCH/badenv.out" 2> "$SCRATCH/badenv.err" || rc=$?
assert_case badenv "$rc" credential_unreadable \
  "non-UTF8 credential env var → exit 3, credential_unreadable, value withheld"

# Case 4 — a credential store that exists and cannot be parsed.
#
# THE ONE CASE WHOSE MEANING GENUINELY INVERTED, and it is a semantic change rather than a
# test that needed updating. It used to assert `credential_unreadable` and, specifically, that
# the message must NOT read as "no credential" — an assertion that exists because reporting a
# corrupt store as absent was a real defect (PR #20 review F3): logging in again cannot fix a
# broken store, so the two situations had to be distinguishable to an automated caller.
#
# Since chela#103 M4 nothing on the startup path opens the file, so there is no fault to
# report and "you have no credential" is the TRUTHFUL message. Both halves of the old
# assertion are therefore inverted below: the code is now `provider_auth`, and the message
# must NOT claim a store was read. Reporting `credential_unreadable` here would now be the
# defect — it would name a fault chela did not observe.
#
# `credential_unreadable` is NOT thereby untested: case 3 (a non-UTF8 credential env var)
# still reaches it, and that is the path a broken credential can still take in v1.
HOME_CORRUPT="$SCRATCH/home-corrupt"
mkdir -p "$HOME_CORRUPT"
printf '{ not json at all' > "$HOME_CORRUPT/credentials.json"
chmod 600 "$HOME_CORRUPT/credentials.json"
rc=$(run_case corrupt "$HOME_CORRUPT")
assert_case corrupt "$rc" provider_auth \
  "an unparseable store is not consulted → exit 3, provider_auth, no fault claimed"
if grep -q "could not be read" "$SCRATCH/corrupt.out"; then
  echo "AUTH-NEGATIVE FAIL [corrupt]: reported reading a store the run must never open"
  FAIL=1
fi

# Case 5 — an expired-but-REFRESHABLE credential with a reachable-looking token endpoint.
#
# WHAT IT PROVED: that a startup token refresh which cannot reach the network arrives as
# `provider_unreachable` rather than as an auth fault, because the operator action is restore
# connectivity and neither auth code says that.
#
# WHAT IT PROVES NOW: that startup performs NO TOKEN EXCHANGE AT ALL. Since chela#103 M4 the
# stored credential is never read, so the refresh it would have triggered never happens. That
# is a stronger statement than case 2's and it is the one worth keeping the fixture for — a
# refreshable credential is the configuration most likely to make a future change quietly
# reintroduce a network call on the credential path.
#
# The assertion is now `provider_auth`, and the SUBSTITUTION is the whole test: if resolution
# ever consults the store again, this case reverts to `provider_unreachable` — the connection
# to 127.0.0.1:1 is refused instantly — and fails loudly with the old code. It cannot pass
# both ways.
#
# THIS CASE STILL DOES NOT TOUCH THE NETWORK. The token_url points at 127.0.0.1:1, which
# refuses instantly and deterministically. Do not repoint it at a public host, and do not
# remove it for looking like a live-network test: it is the tripwire described above.
#
# `provider_unreachable` is no longer reachable from startup auth at all — `InvalidBaseUrl`
# and `Http` now surface elsewhere. Tracked as an exit-code residual on chela#116 rather than
# widened here.
HOME_UNREACHABLE="$SCRATCH/home-unreachable"
mkdir -p "$HOME_UNREACHABLE"
cat > "$HOME_UNREACHABLE/credentials.json" <<JSON
{"oauth":{"accessToken":"$SENTINEL","refreshToken":"$SENTINEL-refresh","expiresAt":1,"scopes":["user:inference"]}}
JSON
chmod 600 "$HOME_UNREACHABLE/credentials.json"
cat > "$HOME_UNREACHABLE/config.json" <<JSON
{"oauth":{"client_id":"cid","authorize_url":"http://127.0.0.1:1/authorize","token_url":"http://127.0.0.1:1/token"}}
JSON
chmod 600 "$HOME_UNREACHABLE/config.json"
rc=$(run_case unreachable "$HOME_UNREACHABLE")
assert_case unreachable "$rc" provider_auth \
  "a refreshable credential triggers no token exchange -> exit 3, provider_auth, no token"

# Case 6 — CLAUDE CODE'S OWN CREDENTIAL STORE, present and readable (chela#103 M4).
#
# THE CASE THE MILESTONE EXISTS FOR, and the one every other case here would miss. Before M4,
# a machine with no `~/.chela` — the normal state, and the state of the machine this was
# written on — fell through to `~/.claude/.credentials.json`, authenticated as the human's
# Claude Code subscription and spent their quota, reporting it as one stderr line and an exit
# code that said nothing. Cases 1-5 all pin `CLAUDE_CONFIG_HOME` at a path that does not
# exist, so none of them can see this.
#
# NON-VACUITY, AND WHERE IT ACTUALLY LIVES. The store is seeded in Claude Code's REAL shape —
# dotted filename, `claudeAiOauth` key, camelCase fields, mode 0600 — because chela rejects a
# world-writable credential file and skips a key it does not recognise. Get any of that wrong
# and the run exits 3 because the fallback was unreadable rather than because it was ignored.
#
# THIS SCRIPT CANNOT TELL THOSE TWO APART BY ITSELF, and an earlier version of this comment
# claimed the sentinel grep below did it. It does not: chela never writes to Claude Code's
# store even before M4, so that grep is true no matter how mis-shaped the fixture is. Rename
# the key to `claude_ai_oauth` and every assertion here still passes.
#
# So the shape is asserted STATICALLY below, against the same filename and key constants
# `claude_code_credential_paths` / `CLAUDE_CODE_OAUTH_KEYS` use, and the proof that a store of
# that shape is genuinely LOADABLE lives in the unit test
# `saved_oauth_is_not_consulted_even_with_a_readable_claude_code_store`, which calls
# `load_oauth_credentials_with_source` and asserts it returns `CredentialStore::ClaudeCode`
# before asserting the resolver ignores it. What THIS case adds is the end-to-end half the
# unit test cannot reach: a real binary, a real exit code, and a real stderr scan.
HOME_NO_CHELA="$SCRATCH/home-no-chela"
CLAUDE_STORE_DIR="$SCRATCH/claude-store"
mkdir -p "$HOME_NO_CHELA" "$CLAUDE_STORE_DIR"
cat > "$CLAUDE_STORE_DIR/.credentials.json" <<JSON
{"claudeAiOauth":{"accessToken":"$SENTINEL","expiresAt":99999999999,"scopes":["user:inference"]}}
JSON
chmod 600 "$CLAUDE_STORE_DIR/.credentials.json"
rc=0
env -u ANTHROPIC_API_KEY -u ANTHROPIC_AUTH_TOKEN \
    "${NON_ANTHROPIC_UNSETS[@]}" \
    CHELA_HOME="$HOME_NO_CHELA" \
    CLAUDE_CONFIG_HOME="$CLAUDE_STORE_DIR" \
    "$BIN" -p "reply exactly OK" --output-format stream-json --policy allow-all \
    --model "$AUTH_NEG_MODEL" \
    > "$SCRATCH/claudecode.out" 2> "$SCRATCH/claudecode.err" || rc=$?
assert_case claudecode "$rc" provider_auth \
  "Claude Code's store is present, valid and IGNORED -> exit 3, provider_auth, no token"
# The old behaviour announced itself on stderr. Its absence is the observable signal that the
# store was not read — and the credential is UNEXPIRED here, so had it been read the run would
# have reached the network instead of exiting 3.
if grep -q "Claude Code store" "$SCRATCH/claudecode.err"; then
  echo "AUTH-NEGATIVE FAIL [claudecode]: chela reported using Claude Code's credential store"
  sed 's/^/    /' "$SCRATCH/claudecode.err"
  FAIL=1
fi
# The fixture must be the shape chela WOULD read, asserted against the real constants rather
# than by eye. `.credentials.json` must be one of CLAUDE_CODE_CREDENTIAL_FILES, `claudeAiOauth`
# one of CLAUDE_CODE_OAUTH_KEYS, and the mode 0600 or `ensure_not_substitutable` refuses it.
# Without these three, this case degrades into "an absent store exits 3", which case 1 already
# proves, and stops testing the fallback at all.
for constant in '".credentials.json"' '"claudeAiOauth"'; do
  if ! grep -qF "$constant" crates/chela-providers/src/oauth.rs; then
    echo "AUTH-NEGATIVE FAIL [claudecode]: fixture uses $constant but the loader no longer does"
    FAIL=1
  fi
done
if ! python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if isinstance(d.get("claudeAiOauth"),dict) and d["claudeAiOauth"].get("accessToken") else 1)' \
     "$CLAUDE_STORE_DIR/.credentials.json"; then
  echo "AUTH-NEGATIVE FAIL [claudecode]: the fixture is not a well-formed Claude Code store"
  FAIL=1
fi
if [ "$(stat -c '%a' "$CLAUDE_STORE_DIR/.credentials.json")" != "600" ]; then
  echo "AUTH-NEGATIVE FAIL [claudecode]: fixture mode is not 0600 — chela would refuse it as substitutable"
  FAIL=1
fi
# Unconsumed and unrewritten: chela never writes to this store, so this asserts only that the
# run left it alone — NOT that it was readable. See the comment above.
if ! grep -qF "$SENTINEL" "$CLAUDE_STORE_DIR/.credentials.json"; then
  echo "AUTH-NEGATIVE FAIL [claudecode]: the run modified a store it must never open"
  FAIL=1
fi

# Case 7 — chela's OWN store holding a VALID, UNEXPIRED credential, ignored.
#
# Case 2 covers chela's own store but seeds it EXPIRED, so a regression there could be excused
# as "expiry rejected it". This is the symmetric partner to case 6: the credential is good, it
# is in chela's own store, and it must still not authenticate the run. Had it been read, the
# run would have reached the network rather than exiting 3.
HOME_VALID="$SCRATCH/home-valid"
mkdir -p "$HOME_VALID"
cat > "$HOME_VALID/credentials.json" <<JSON
{"oauth":{"accessToken":"$SENTINEL","expiresAt":99999999999,"scopes":["user:inference"]}}
JSON
chmod 600 "$HOME_VALID/credentials.json"
rc=$(run_case validstore "$HOME_VALID")
assert_case validstore "$rc" provider_auth \
  "a VALID credential in chela's own store is ignored -> exit 3, provider_auth, no token"
if ! grep -qF "$SENTINEL" "$HOME_VALID/credentials.json"; then
  echo "AUTH-NEGATIVE FAIL [validstore]: the store was modified by a run that must not read it"
  FAIL=1
fi

# Non-vacuity: if no case ran, a green result would prove nothing.
if [ "$checked" -eq 0 ]; then
  echo "AUTH-NEGATIVE FAILED: no cases executed"
  exit 2
fi

# And prove the leak check itself can fail — otherwise "no token found" might just mean the
# grep never worked. Feed it a file that definitely contains the sentinel.
printf 'contains %s here\n' "$SENTINEL" > "$SCRATCH/canary"
if ! grep -qF "$SENTINEL" "$SCRATCH/canary"; then
  echo "AUTH-NEGATIVE FAILED: the leak detector cannot find a known sentinel — it is inert"
  exit 2
fi

if [ "$FAIL" -ne 0 ]; then
  echo "AUTH-NEGATIVE FAILED"
  exit 1
fi
echo "AUTH-NEGATIVE ok: $checked cases — exit 3, fatal error event, valid NDJSON, no panic, no plaintext token"
