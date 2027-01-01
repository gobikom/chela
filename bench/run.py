#!/usr/bin/env python3
"""chela benchmark runner — Plan A T4 (design §8.1).

Safety contract (peer-review R2):
- --max-runs and --harness are REQUIRED (no unlimited default); exceeding max aborts.
- Retries hard-disabled. One task attempt = one run, pass or fail.
- Every run executes in a disposable temp workdir (fixture copied in, deleted after).
- Credential scrub: GH_TOKEN/GITHUB_TOKEN/gh config removed from run env; fixture git
  remotes stripped. No push/merge/deploy possible from inside a run.
- verify_cmd first token must be in VERIFY_ALLOWLIST.
- Stall detection: no stdout/stderr from harness for STALL_TIMEOUT s while running.
- Never silent (chela#774/#776): the JSONL ends with a campaign_end trailer, the run exits
  non-zero when no run was counted, and env_pass values are redacted from every record.
"""
import argparse, difflib, hashlib, json, math, os, shlex, shutil, signal, subprocess, sys, tempfile, time
import errno, re, stat, threading, traceback
from decimal import Decimal
from pathlib import Path

from fixture_version import FIXTURE_DIGEST_VERSION
from scope_exempt import (ALL_EXEMPT_PREFIXES, EXEMPT_SAMPLE_MAX, arm_prefixes, is_bare_state_dir, is_scope_exempt,
                          removed_unproven, summarize_exempt)

try:
    import yaml
except ImportError:
    sys.exit("pyyaml is required: pip install pyyaml")

STALL_TIMEOUT = 600
STREAM_MAX_BYTES = 8 * 1024 * 1024  # cap stream accumulation to prevent OOM on verbose harnesses
CHELA_AGENT_SDK_BIN = "/home/goko/repos/agents/chela/target/release/chela"

# The families' permission flags differ: Claude Code runs --permission-mode acceptEdits, chela
# --policy allow-all. Under `-p`, acceptEdits may deny Bash, so a CC arm could be unable to run
# tests. This is not confirmed live (chela#774); every CC record carries permission_denials from
# the result event so a campaign shows it. test_fair_arm_tail_flags_are_pinned_per_family pins
# both families' flags.
def _cc(model):
    return lambda p, c: ["claude", "-p", p, "--model", model, "--output-format", "stream-json",
                         "--verbose", "--permission-mode", "acceptEdits", "--max-turns", str(c["cap"])]

def _chela(model, binary=None):
    return lambda p, c: [binary or c["chela_bin"], "-p", p, "--output-format", "stream-json",
                         "--model", model, "--policy", "allow-all"]

# Argv builders: (prompt, ctx) -> argv; ctx carries the turn cap and the pinned chela binary.
# The four fair arms (chela#766) share prompt, fixture, sandbox, timeout and turn cap; they
# differ only in binary, model id and the NAMED env vars in ARM_META[arm]["env_pass"].
# codex CANNOT run Claude models — a different-model REFERENCE arm, documented deviation.
# Paired arms (B23): the SAME model through two harnesses, subscription OAuth for both. chela
# routes the `chatgpt-codex/` prefix to the Codex provider and strips it to this wire id
# (responses_api::wire_model, no registry gate); `gpt-6.2-sol` is in the codex CLI model list.
# chela's usage price table does not list it yet, so chela-codex records no cost for it.
PAIR_MODEL = "gpt-6.2-sol"
OPENAI_MODEL = "gpt-6.1-terra"
OPENAI_KEY = "OPENAI_API_KEY"
CODEX_KEY = "CODEX_API_KEY"  # codex-cli 0.180.0 local exec's environment auth
CODEX_OPENAI_HOME = "/tmp/chela-codex-home"
CHELA_CODEX_PREFIX = "chatgpt-codex/"
# codex-cli 0.172.0 removed --full-auto (checked against that version). The codex arms run codex's
# own workspace-write sandbox, nested inside bwrap: tool commands stay offline, as under the old
# --full-auto, and the codex process itself still reaches the API (B25, measured with 0.172.0).
CODEX_SANDBOX = ["-s", "workspace-write"]
HARNESSES = {
    "claude-code":     _cc("claude-sonnet-5-5"),
    "chela-native":    _chela("claude-sonnet-5-5"),
    "chela-glm":       _chela("glm-5.3"),
    "claude-code-glm": _cc("glm-5.3"),
    # The pre-#766 "chela" arm: chela driving Claude Code through the agent-sdk subprocess
    # provider. 2026-08-08 measured this, so it is NOT a chela-native baseline.
    "chela-agent-sdk": _chela("agent/claude-sonnet-5", CHELA_AGENT_SDK_BIN),
    "codex":   lambda p, c: ["codex", "exec", *CODEX_SANDBOX, "--skip-git-repo-check", p],
    "chela-codex": _chela(CHELA_CODEX_PREFIX + PAIR_MODEL),
    # --json: codex-cli 0.172.0 `codex exec --json` prints events as JSONL (B26, `codex exec --help`)
    "codex-sol": lambda p, c: ["codex", "exec", "--json", "-m", PAIR_MODEL, *CODEX_SANDBOX,
                               "--skip-git-repo-check", p],
    "chela-openai": _chela(OPENAI_MODEL),
    # no web search: it is billed per call, which the token counts do not show
    "codex-openai": lambda p, c: ["codex", "exec", "--json", "-m", OPENAI_MODEL, *CODEX_SANDBOX,
                                  "--web-search", "disabled", "--skip-git-repo-check", p],
    "thclaws": lambda p, c: ["thclaws", "-p", p, "-m", "agent/claude-sonnet-5"],
    "dummy":   lambda p, c: ["sh", "-c", "echo dummy-harness-ran > harness-output.txt"],
}
# metrics: which stream parser reads the record's tokens/cost ("cc" = Claude Code `result`,
# "chela" = chela `process_end`). env_pass: env var NAMES copied from the operator's
# environment; a missing one fails the run closed. Values never enter argv, records or logs.
# Arms whose CLI has no turn-cap flag: their records carry turn_cap=null, turn_cap_unsupported.
NO_TURN_CAP_ARMS = {"codex", "codex-sol", "codex-openai"}
ARM_META = {
    "claude-code":     {"model": "claude-sonnet-5-5", "metrics": "cc", "env_pass": ["ANTHROPIC_API_KEY"]},
    "chela-native":    {"model": "claude-sonnet-5-5", "metrics": "chela", "env_pass": ["ANTHROPIC_API_KEY"]},
    "chela-glm":       {"model": "glm-5.3", "metrics": "chela", "env_pass": ["GLM_API_KEY", "GLM_BASE_URL"]},
    "claude-code-glm": {"model": "glm-5.3", "metrics": "cc",
                        "env_pass": ["ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN"]},
    "chela-agent-sdk": {"model": "agent/claude-sonnet-5", "metrics": "chela", "env_pass": [],
                        "baseline": False},
    # OAuth, no env_pass: the token is the bound codex-auth dir, and CHELA_HOME points at it.
    "chela-codex":     {"model": CHELA_CODEX_PREFIX + PAIR_MODEL, "metrics": "chela",
                        "env_pass": [], "baseline": False, "chela_home": True},
    "chela-openai":    {"model": OPENAI_MODEL, "metrics": "chela",
                        "env_pass": [OPENAI_KEY], "baseline": False},
    "codex-openai":    {"model": OPENAI_MODEL, "env_pass": [OPENAI_KEY], "baseline": False},
}
# codex-sol is deliberately NOT in ARM_META, like `codex`: codex's usage events are not a measured
# metrics source (their schema is unverified against a live run), so tokens/cost stay unavailable
# (the record has no metrics keys); `codex_usage` is recorded as information only (B26).
# What each arm's stdout is declared to be, which decides what a non-JSON line means (B26):
#   json   (default) a stream-json arm: every non-JSON line is a stream_parse_error
#   jsonl  `codex exec --json`: stderr is captured apart (B34), so a plain stdout line is noise
#          (stream_noise_lines), a defense in depth; only a line that opens a JSON object and does not parse is an error
#   plain  `codex exec`: declares no JSON stream, nothing is parsed or counted
STREAM_KIND = {"codex": "plain", "codex-sol": "jsonl", "codex-openai": "jsonl", "dummy": "plain"}
PARSE_SAMPLES_MAX, PARSE_SAMPLE_CLIP = 3, 120
# chela's own info lines (B32, chela#1123) normally arrive on stderr, captured apart since B34; this
# classifier is the fallback for one that still lands on a chela-* stdout: `[tag] text`
# where the text fully matches one benign message shape chela prints (strict allowlist, from the print
# sites in crates/). Anything else under a listed tag, and any line holding `{"`, stays a parse error.
# Left out on purpose, as signals: [skills] warning (skills.rs:205), [prompt] WARNING (prompt.rs:89),
# [compact] lines other than the two below (the "summary covers only part" line, compact.rs:595, is lossy
# context), [agents] (subagent.rs:205/486, main.rs:3616/3905: errors, or a raised timeout), [chela], [git],
# [agent_sdk], [mcp:..], and the CHELA_PROMPT_DEBUG section lines (prompt.rs:639: prompt text as label).
_M = r"[\w./:@+-]+"
INFO_SHAPES = {
    "skills": [r"discovered \d+ skills: [\w .,:/-]*",                                # main.rs:3582
               r"no filesystem skills; built-in fallback active: [\w, -]*"],          # main.rs:3593
    "cost": [rf"no pricing for model={_M}; cost is reported as n/a",                  # main.rs:6911
             rf"model={_M} pricing_source=[\w-]+"],                                   # main.rs:6938
    "prompt": [r"system prompt: \d+ chars \(~\d+ tokens, \d+ sections\)",             # prompt.rs:632
               r"override loaded: '[^']*' from \S.*"],                                # prompt.rs:101
    "compact": [r"trigger=[\w-]+ occupancy \d+%: [\w -]+ — \d+ -> \d+ est\. tokens, "
                r"exhausted=false, ratio=[\d.]+",                                     # conversation.rs:4588
                r"\d+ → \d+ tokens"],                                                # main.rs:2471
}
INFO_SHAPES = {t: [re.compile(x) for x in xs] for t, xs in INFO_SHAPES.items()}
INFO_TAGS = frozenset(INFO_SHAPES)
INFO_LINE_RE = re.compile(r"\[([a-z][a-z0-9_-]{0,23})\] ([ -~\u00a0-\U0010ffff]+)\Z")
# Second guard, searched anywhere in the text: it wins over the allowlist (the safer side: a false
# parse error only weakens a run, a false info line hides a failure).
INFO_BAD_RE = re.compile(r"warn|error|fail|panic|fatal|exception|traceback|cannot|could not|unable|"
                         r"denied|timeout|abort|did not load|unavailable|must be", re.I)
INFO_EVENT_RE = re.compile(r'\{\s*"')  # an event fused onto an info prefix is never info
INFO_STRIP_RE = re.compile("[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
INFO_KINDS_MAX, INFO_KEY_CLIP = 20, 40


def classify_info_line(line):
    """The (tag, text) of a chela info line, else None. `line` is already stripped. Run before any
    bucketing, so a flagged line never reaches stream_info_kinds."""
    hit = INFO_LINE_RE.match(line)
    if not hit or hit.group(1) not in INFO_TAGS:
        return None
    tag, text = hit.groups()
    if INFO_EVENT_RE.search(text) or INFO_BAD_RE.search(text):
        return None
    return (tag, text) if any(x.fullmatch(text) for x in INFO_SHAPES[tag]) else None


def _key_leaks(key, secrets):
    """True when the (digit-folded) key holds an 8+ char fragment of a digit-folded secret value: a fold
    makes a value no longer a substring, so the serializer's own check cannot see it (B32 round 2)."""
    k = INFO_STRIP_RE.sub("", key)
    for v in _live(secrets).values():
        f = re.sub(r"\d+", "#", _squash(v))
        if len(f) >= 8 and any(f[i:i + 8] in k for i in range(len(f) - 7)):
            return True
    return False


def note_info_line(kinds, line, secrets):
    """Count one info line under its normalised kind (digits folded, redacted, clipped to
    INFO_KEY_CLIP); the first line of a kind is kept as its sample. At most INFO_KINDS_MAX kinds:
    later new kinds are counted under `_other`, so a flood cannot grow the record. Invisible
    characters are stripped BEFORE the scrub (a secret with a zero-width character inside is then
    recognised), the key is built from the scrubbed text, and a key that still holds a folded
    secret fragment is counted under `_withheld` with no sample."""
    safe = redact_then_clip(INFO_STRIP_RE.sub("", line), PARSE_SAMPLE_CLIP, secrets)
    key = re.sub(r"\d+", "#", safe)[:INFO_KEY_CLIP]
    if _key_leaks(key, secrets) or _key_leaks(safe, secrets):
        key, safe = "_withheld", WITHHELD
    elif key not in kinds and len(kinds) >= INFO_KINDS_MAX:
        key = "_other"
    if key not in kinds:
        kinds[key] = {"count": 0, "sample": safe}
    kinds[key]["count"] += 1


STDERR_DETAIL_MAX, STDERR_JOIN_SECS = 2000, 2


class _StderrReader(threading.Thread):
    """Drains the harness's stderr pipe so it can never fill and block the harness (B34, chela#1123).
    Keeps the first `cap` bytes (the rest is discarded) and, apart, a rolling tail of the last
    AUTH_TAIL bytes (the real end of stderr, for the auth scan). `last_activity` feeds stall
    detection. Any read failure is recorded in `error` and the pipe is still drained to EOF, so the
    harness never blocks on a full pipe. The thread closes the pipe object itself when it ends."""

    def __init__(self, pipe, cap):
        super().__init__(daemon=True)
        self.pipe, self.cap, self.last_activity = pipe, cap, time.time()
        self.chunks, self.total, self.tail = [], 0, b""
        self.truncated, self.error, self._stop_now = False, None, False

    def _read(self):
        return os.read(self.pipe.fileno(), 65536)

    def run(self):
        try:
            while True:
                try:
                    data = self._read()
                except Exception as e:  # noqa: BLE001 - recorded, then drained below
                    en = getattr(e, "errno", None)
                    self.error = type(e).__name__ + (f"[{en}]" if en is not None else "")
                    return self._drain()
                if not data or self._stop_now:
                    return
                self.last_activity = time.time()
                self.tail = (self.tail + data)[-AUTH_TAIL:]
                if self.total < self.cap:
                    self.chunks.append(data)
                    self.total += len(data)
                else:
                    self.truncated = True
        finally:
            try:
                self.pipe.close()
            except Exception:  # noqa: BLE001
                pass

    def _drain(self):
        try:
            while os.read(self.pipe.fileno(), 65536) and not self._stop_now:
                self.last_activity = time.time()
        except Exception:  # noqa: BLE001
            pass

    def collect(self):
        """(bytes, truncated, incomplete) once the process has exited. A background child that still
        holds the pipe open cannot hang the run: the join is bounded, the thread is told to stop, and
        `incomplete` says the stream may have more to come."""
        self.join(STDERR_JOIN_SECS)
        # Asked before the stop: once told to stop, the thread may drop what it reads and be gone.
        incomplete = self.is_alive()
        self._stop_now = True
        data = b"".join(self.chunks)
        return data, self.truncated or len(data) > self.cap, incomplete


def _safe_sample(line, secrets):
    """A line as a record may keep it: invisible characters stripped BEFORE the scrub, then redacted
    and clipped (B32 round 2); a sample that still holds a folded secret fragment is withheld."""
    s = redact_then_clip(INFO_STRIP_RE.sub("", line), PARSE_SAMPLE_CLIP, secrets)
    return WITHHELD if _key_leaks(s, secrets) else s


def analyze_stderr(raw, secrets):
    """The `stderr_*` information keys for a harness's stderr (B34): a line count, B32-style kind
    buckets (cap INFO_KINDS_MAX + `_other`, `_withheld`), and warning-looking lines (INFO_BAD_RE)
    counted apart, with redacted samples (the first warning and the last two). Information only:
    nothing here weakens a run. Only the first STDERR_DETAIL_MAX ordinary lines are bucketed in
    detail; later ones count under `_other`, so the redaction cost stays bounded."""
    lines, warn, kinds, first, last = 0, 0, {}, None, []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        lines += 1
        if INFO_BAD_RE.search(INFO_STRIP_RE.sub("", line)):
            warn += 1
            if warn == 1:
                first = line
            else:
                last = (last + [line])[-2:]
        elif lines - warn <= STDERR_DETAIL_MAX:
            note_info_line(kinds, line, secrets)
        else:
            kinds.setdefault("_other", {"count": 0, "sample": "(not sampled)"})["count"] += 1
    if not lines:
        return {}
    out = {"stderr_lines": lines, "stderr_kinds": kinds}
    if warn:
        out["stderr_warning_lines"] = warn
        out["stderr_warning_samples"] = [_safe_sample(x, secrets) for x in [first] + last]
    return out


def auth_scan_text(raw_stdout, err_tail):
    """What the auth signature is searched in: the real end of stderr, plus the error-typed JSON
    events of the stdout tail, plus the plain stdout tail only when stderr said nothing (a harness that
    reports on stdout alone). With stderr present, an agent's own words ("HTTP 401" in a result)
    never turn a task fail into infra_error:auth (B34)."""
    parts = [err_tail] if err_tail else [raw_stdout[-AUTH_TAIL:]]
    for line in raw_stdout[-4 * AUTH_TAIL:].decode("utf-8", errors="replace").splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if isinstance(ev, dict) and re.search(r"error|fail", str(ev.get("type")), re.I):
            parts.append(line.encode()[-AUTH_TAIL:])
    return b"\n".join(parts).decode("utf-8", errors="replace")


VERIFY_DETAIL_CLIP = 400
PINNED_CHELA_ARMS = {"chela-native", "chela-glm", "chela-codex", "chela-openai"}
# Keep OAuth staging and API-key auth separate. Both pairs differ in harness but are not fair
# arms: Codex has no turn cap and no measured cost.
PAIRED_ARMS = {"chela-codex", "codex-sol"}
OPENAI_ARMS = {"chela-openai", "codex-openai"}
# The arms the fair-arms invariant covers: same prompt, fixture, sandbox, timeout, cap.
FAIR_ARMS = {"claude-code", "chela-native", "chela-glm", "claude-code-glm"}
VERIFY_ALLOWLIST = {"cargo", "npm", "pnpm", "npx", "pytest", "python3", "vitest", "grep", "test", "diff"}

SAFE_ENV = {"PATH", "LANG", "LC_ALL", "TERM", "TZ", "USER", "SHELL"}

def host_helper_env():
    return {k: v for k, v in os.environ.items() if k not in (OPENAI_KEY, CODEX_KEY)}


def harness_env():
    """Allowlist env for the agent CLI. Keeps real HOME (CLIs read their own auth
    from ~/.claude etc.) but drops ALL other vars incl. tokens, SSH_AUTH_SOCK,
    cloud creds. Full harness confinement (bwrap, HOME isolation with only the
    CLI auth dir mounted) is tracked as the sandbox issue — baselines are blocked
    on it (see README)."""
    env = {k: os.environ[k] for k in SAFE_ENV if k in os.environ}
    env["HOME"] = os.environ.get("HOME", "/nonexistent")
    env["GH_CONFIG_DIR"] = "/nonexistent"
    env["GIT_CONFIG_GLOBAL"] = "/nonexistent"
    env["GIT_CONFIG_SYSTEM"] = "/dev/null"
    return env

def verify_env(workdir):
    """Fully scrubbed env for verify_cmd: HOME repointed at the disposable
    workdir — no operator dotfiles, keys, or tokens reachable via env."""
    env = {k: os.environ[k] for k in SAFE_ENV if k in os.environ}
    env["HOME"] = str(workdir)
    env["GH_CONFIG_DIR"] = "/nonexistent"
    env["GIT_CONFIG_GLOBAL"] = "/nonexistent"
    env["GIT_CONFIG_SYSTEM"] = "/dev/null"
    return env

# Runs a verify_script and gives its exit code the verdict marker verify_ast prints (B29, chela#1112).
# fd 1 is pointed at fd 2 for the whole run, so neither the script nor a child process can write to the
# marker's channel: the marker goes to a saved copy of the real stdout. Only a failure caused by what the
# agent left in the workdir is a reject: a missing/unreadable/non-regular file under the cwd, malformed
# YAML, undecodable text, runaway recursion. Anything else (a bare missing executable, a path outside the
# workdir, an ImportError, a bug in the verifier) and any exit other than 0 / 1 prints no marker, so
# run.py records VERIFY_ERROR. bwrap or interpreter failure never reaches this code.
SCRIPT_WRAPPER = (
    "import os, runpy, sys\n"
    "p = sys.argv[1]\n"
    "sys.argv = [p]\n"
    "out = os.fdopen(os.dup(1), 'w')\n"
    "os.dup2(2, 1)\n"
    "cwd = os.path.realpath(os.getcwd())\n"
    "try:\n"
    "    import yaml\n"
    "    YE = (yaml.YAMLError,)\n"
    "except Exception:\n"
    "    YE = ()\n"
    "def from_workdir(e):\n"
    "    if isinstance(e, (UnicodeDecodeError, RecursionError) + YE):\n"
    "        return True\n"
    "    if not isinstance(e, (FileNotFoundError, NotADirectoryError, IsADirectoryError, PermissionError)):\n"
    "        return False\n"
    "    tb = e.__traceback__\n"
    "    while tb:\n"
    "        if tb.tb_frame.f_code.co_name == '_execute_child':\n"  # subprocess: a missing executable
    "            return False\n"
    "        tb = tb.tb_next\n"
    "    for f in (e.filename, e.filename2):\n"
    "        if f is not None:\n"
    "            q = os.path.normpath(os.path.join(cwd, os.fsdecode(f)))\n"
    "            if q == cwd or q.startswith(cwd + os.sep):\n"
    "                return True\n"
    "    return False\n"
    "try:\n"
    "    runpy.run_path(p, run_name='__main__')\n"
    "    code = 0\n"
    "except SystemExit as e:\n"
    "    code = e.code if e.code is not None else 0\n"
    "except BaseException as e:\n"
    "    import traceback; traceback.print_exc()\n"
    "    if not from_workdir(e):\n"
    "        sys.exit(2)\n"
    "    code = 1\n"
    "if type(code) is int and code in (0, 1):\n"
    "    word = 'accept' if code == 0 else 'reject'\n"
    "    try:\n"
    "        out.write('VERDICT: ' + word + '\\n'); out.flush()\n"
    "    except (OSError, ValueError):\n"  # the saved fd was closed: say so on stderr (unauthenticated, #1122)
    "        try:\n"
    "            sys.stderr.write('VERDICT-FALLBACK: ' + word + '\\n'); sys.stderr.flush()\n"
    "        except (OSError, ValueError):\n"
    "            pass\n"
    "    sys.exit(code)\n"
    "print('verify script exited with', repr(code), file=sys.stderr); sys.exit(2)\n"
)

# Tasks graded by the tree-sitter verifiers in bench/verify_ast (B26, chela#1100). Listed here, not
# imported: importing verify_ast is cheap but the wheels must not load in the driver process.
# None at present: the s3, b4 and f1 checkers were retired with their tasks (README, "Retired tasks").
AST_TASKS = ()
AST_CLI = Path(__file__).resolve().parent / "verify_ast" / "cli.py"
AST_SOURCES = ("verify_ast", "ast-wheels.sha256")  # the grader's identity, hashed into task_sha256


def load_task(path: Path) -> dict:
    t = yaml.safe_load(path.read_text())
    for req in ("id", "prompt"):
        if req not in t:
            _die(f"task {path}: missing required field '{req}'")
    if "verify_cmd" not in t and "verify_script" not in t and "verify_ast" not in t:
        _die(f"task {path}: needs verify_cmd, verify_script or verify_ast")
    if "verify_ast" in t and t["verify_ast"] not in AST_TASKS:
        _die(f"task {path}: verify_ast {t['verify_ast']!r} is not one of {', '.join(AST_TASKS) or '(none)'}")
    for k, ok in (("id", lambda v: isinstance(v, (str, int)) and not isinstance(v, bool)),
                  ("prompt", lambda v: isinstance(v, str) and v.strip()),
                  ("fixture", lambda v: v is None or isinstance(v, str)),
                  ("verify_cmd", lambda v: isinstance(v, str) and v.strip()),
                  ("verify_script", lambda v: isinstance(v, str) and v.strip()),
                  ("timeout_secs", lambda v: isinstance(v, int) and not isinstance(v, bool) and v > 0)):
        if k in t and not ok(t[k]):  # a bad field would abort the campaign mid-way (#1061 S9)
            _die(f"task {path}: field '{k}' has the wrong type or value: {t[k]!r:.60}")
    if t.get("allowed_edits") is not None and not isinstance(t["allowed_edits"], list):
        _die(f"task {path}: allowed_edits must be a list of paths, not {type(t['allowed_edits']).__name__}")
    for f in t.get("allowed_edits") or []:
        if not isinstance(f, str):
            _die(f"task {path}: allowed_edits entry {f!r} is not a path")
        nf = os.path.normpath(f)
        if is_scope_exempt(nf, ALL_EXEMPT_PREFIXES) or nf + "/" in ALL_EXEMPT_PREFIXES:
            _die(f"task {path}: allowed_edits entry {f!r} is under a scope-exempt path, so the "
                     "scope check would drop it with no message (chela#779)")
    return t

DIFF_MAX_BYTES = 512 * 1024
TREE_HASH_MAX = 64 * 1024 * 1024  # files larger: size+head hashed, never fully read

# Per-harness sandbox profiles. The fair arms authenticate by env_pass only, so they bind no
# credentials and no ~/.claude.json: HOME is an empty tmpfs, which leaves Claude Code with no
# MCP servers, user skills or trust state and chela with a clean $CHELA_HOME (chela#766).
# codex/thclaws: whole auth dir RW — layouts are opaque; acceptable for TRUSTED-SUT
# baselines only (adversarial scope stays gated on issue #3 follow-ups).
HARNESS_PROFILES = {
    "claude-code":     {"rw": [], "ro": ["~/.npm-global"]},
    "claude-code-glm": {"rw": [], "ro": ["~/.npm-global"]},
    # The arms' scope-exempt state dirs live in scope_exempt.py, shared with report.py.
    "chela-native":    {"rw": [], "ro": [], "ro_chela_bin": True},
    "chela-glm":       {"rw": [], "ro": [], "ro_chela_bin": True},
    "codex":       {"rw": ["~/.codex"], "ro": ["~/.npm-global"]},
    # B23 fix round: a paired arm never binds a real OAuth store. run_one stages a copy of the
    # one auth file in a private temp dir and binds that dir (see stage_auth).
    "codex-sol":   {"rw": [], "ro": ["~/.npm-global"], "staged_auth": "codex"},
    # A staged copy of $CHELA_HOME/codex-auth/default.json, bound RW (a refresh rewrites it) at
    # ~/.chela/codex-auth; nothing else of the real CHELA_HOME and not ~/.codex (B23).
    "chela-codex": {"rw": [], "ro": [], "ro_chela_bin": True, "staged_auth": "chela"},
    "chela-openai": {"rw": [], "ro": [], "ro_chela_bin": True},
    "codex-openai": {"rw": [], "ro": ["~/.npm-global"]},
    "thclaws":     {"rw": ["~/.thclaws", "~/.claude/.credentials.json"],
                    "ro": ["~/ops/bin", "~/repos/agents/thclaws/target/release/thclaws"]},
    "chela-agent-sdk": {"rw": [], "ro": ["~/.claude/.credentials.json", CHELA_AGENT_SDK_BIN]},
}
DEFAULT_PROFILE = {"rw": [], "ro": []}

def fixture_exempt_paths(task, fixture_root):
    """Fixture files under a harness scope_exempt prefix: the scope check would never see an
    agent's edits to them, so main() refuses such a task (chela#779)."""
    fixture = task.get("fixture")
    src = Path(fixture_root) / fixture if fixture else None
    if not src or not src.is_dir():
        return []
    return sorted(str(p.relative_to(src)) for p in src.rglob("*")
                  if str(p.relative_to(src)).startswith(ALL_EXEMPT_PREFIXES)
                  or any(str(p.relative_to(src)) + "/" == x for x in ALL_EXEMPT_PREFIXES))

# --- paired-arm OAuth staging (B23 fix round) -------------------------------------------------
# Neither real store is ever bound into the sandbox. Per run, ONE auth file is copied into a
# private (0700) temp dir, that dir is bound RW (a token refresh rewrites the file), and the
# result is copied back only if it still parses and keeps every token field.
STAGE_LAYOUT = {  # kind -> (subdir of the stage, path under the sandbox HOME)
    "chela": ("codex-auth", os.path.join(".chela", "codex-auth")),
    "codex": ("codex", ".codex"),
}
STAGE_FILE = {"chela": "default.json", "codex": "auth.json"}  # chela profile "default"
AUTH_KIND = {"chela-codex": "chela", "codex-sol": "codex"}
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.")


def real_auth_file(harness, environ=None):
    """The operator's auth file for a paired arm. $CHELA_HOME / $CODEX_HOME, when set, win."""
    environ = os.environ if environ is None else environ
    home = os.path.expanduser("~")
    if AUTH_KIND[harness] == "chela":
        base = environ.get("CHELA_HOME") or os.path.join(home, ".chela")
        return Path(base) / "codex-auth" / STAGE_FILE["chela"]
    return Path(environ.get("CODEX_HOME") or os.path.join(home, ".codex")) / STAGE_FILE["codex"]


def token_paths(obj, prefix=""):
    """{path: value} for every string under a token-like key (a key containing `token`, or
    account_id), at any depth. A token key holding a non-string maps to None."""
    found = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}/{k}"
            if isinstance(v, (dict, list)):
                found.update(token_paths(v, path))
            elif "token" in str(k).lower() or k == "account_id":
                found[path] = v if isinstance(v, str) else None
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            found.update(token_paths(v, f"{prefix}/{i}"))
    return found


def read_auth(path):
    """(token_paths, None) for a parseable auth JSON object, else (None, reason). The reason
    names a problem, never a value."""
    try:
        obj = json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None, "unreadable or not JSON"
    if not isinstance(obj, dict):
        return None, "not a JSON object"
    paths = token_paths(obj)
    if not paths:
        return None, "no token fields"
    return paths, None


def auth_valid_writeback(staged, source_paths):
    """A staged file may replace the real one only if it parses, every token-like field is a
    non-empty string, and no field the source had is gone (a truncated write)."""
    paths, why = read_auth(staged)
    if paths is None:
        return False
    return (all(isinstance(v, str) and v for v in paths.values())
            and set(source_paths) <= set(paths))


def add_auth_secrets(harness, path, secrets=None):
    """Token values of an auth file into SECRETS under synthetic names; never printed. A value
    shorter than SECRET_MIN cannot be redacted reliably and is skipped."""
    secrets = SECRETS if secrets is None else secrets
    paths, _ = read_auth(path)
    for k, v in (paths or {}).items():
        if isinstance(v, str) and len(v) >= SECRET_MIN:
            # the value's hash is in the name: an old and a refreshed token are both kept
            secrets[f"auth:{harness}:{k}:{hashlib.sha256(v.encode()).hexdigest()[:8]}"] = v


def stage_auth(harness, environ=None):
    """(stage_dir, source_path, source_token_paths): the one auth file copied into a fresh 0700
    dir, 0600. Raises RuntimeError (an infra failure of the run) when the login is missing."""
    src = real_auth_file(harness, environ)
    paths, why = read_auth(src)
    if paths is None:
        raise RuntimeError(f"{harness}: no usable login at the auth store ({why}); log in first")
    stage = Path(tempfile.mkdtemp(prefix="chela-bench-auth-"))
    try:
        kind = AUTH_KIND[harness]
        sub = stage / STAGE_LAYOUT[kind][0]
        sub.mkdir(mode=0o700)
        dst = sub / STAGE_FILE[kind]
        fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(src.read_bytes())
    except BaseException:
        shutil.rmtree(stage, ignore_errors=True)
        raise
    return stage, src, paths


def finish_auth(harness, stage, src, src_paths, secrets=None):
    """After the run: learn the (possibly refreshed) token values so they are redacted, copy the
    staged file back only if valid, always remove the stage. Returns written|unchanged|rejected."""
    kind = AUTH_KIND[harness]
    staged = Path(stage) / STAGE_LAYOUT[kind][0] / STAGE_FILE[kind]
    result = "rejected"
    try:
        add_auth_secrets(harness, staged, secrets)
        add_auth_secrets(harness, src, secrets)
        if auth_valid_writeback(staged, src_paths):
            new = staged.read_bytes()
            if new == src.read_bytes():
                result = "unchanged"
            else:
                tmp = src.with_name(f".{src.name}.bench-{os.getpid()}.tmp")
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(new)
                os.replace(tmp, src)
                result = "written"
    except OSError:
        result = "rejected"
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return result


def paired_preflight(harness, identity, environ=None):
    """Why a paired arm cannot run, as a list of messages (empty = ready). Names only, never a
    value: the campaign refuses before any run is spent."""
    environ = os.environ if environ is None else environ
    bad = []
    if (identity or {}).get("harness_version_error"):
        bad.append(f"{harness}: identity probe failed ({identity['harness_version_error']})")
    kind = AUTH_KIND[harness]
    ch = environ.get("CHELA_HOME")
    if kind == "chela" and ch:
        if not os.path.isabs(ch):
            bad.append(f"{harness}: CHELA_HOME must be an absolute path")
        elif os.path.islink(os.path.join(ch, "codex-auth")):
            bad.append(f"{harness}: $CHELA_HOME/codex-auth is a symlink; refused")
        elif os.path.basename(os.path.realpath(os.path.join(ch, "codex-auth"))) != "codex-auth":
            bad.append(f"{harness}: $CHELA_HOME/codex-auth does not resolve to a codex-auth dir")
    if kind == "codex" and environ.get("CODEX_HOME") and not os.path.isabs(environ["CODEX_HOME"]):
        bad.append(f"{harness}: CODEX_HOME must be an absolute path")
    if not bad or not any("CHELA_HOME" in m or "CODEX_HOME" in m or "symlink" in m for m in bad):
        _, why = read_auth(real_auth_file(harness, environ))
        if why:
            how = "chela login codex" if kind == "chela" else "codex login"
            bad.append(f"{harness}: no usable login at the auth store ({why}); run `{how}` first")
    return bad


# Auth failure signatures: a run that exits nonzero with one of these is infrastructure, not a
# task failure. Includes chela's own messages (error.rs MissingCodexAuth / CODE_PROVIDER_AUTH).
AUTH_RE = re.compile(
    r"(?:http|status|error)\W{0,3}401\b|\b401\W{1,3}unauthori[sz]ed|invalid_grant"
    r"|token\W+(?:has\W+)?expired|expired\W+token|not\W+logged\W+in|(?:chela|codex)\W+login"
    r"|no chatgpt/codex (?:subscription )?auth"
    r"|refresh\w*\W(?:\w+\W+){0,6}?fail|fail\w*\W(?:\w+\W+){0,6}?refresh",
    re.IGNORECASE)
AUTH_TAIL = 2000  # only the end of the stream is scanned: an error is the last thing a run says,
#                   and agent text earlier on (a task about logins or HTTP 401) must not match
AUTH_STOP_AFTER = 2  # consecutive auth-infra records that stop an arm
# A CLI usage error (a flag the installed codex no longer knows) is infra too, and repeats on every
# run, so one record stops the arm (B25). clap's own line formats, anchored on line starts; a usage
# error prints a few lines and no agent output, so the whole stream must be small (not a wall time).
USAGE_RE = re.compile(r"^error: unexpected argument '|^error: unrecognized subcommand '"
                      r"|^error: invalid value '[^']*' for '|^Usage: codex", re.M)
USAGE_MAX_BYTES = 4096
USAGE_ARMS = PAIRED_ARMS | OPENAI_ARMS | {"codex"}
INFRA_STOP_AFTER = {"auth": AUTH_STOP_AFTER, "harness_usage": 1}


def sandbox_cmd(inner, workdir, net, extra_ro=(), auth=False, harness=None, chela_bin=None,
                auth_stage=None):
    """Wrap a command in bwrap: empty tmpfs HOME + minimal binds. Everything
    outside workdir is invisible or read-only. net=False adds --unshare-net
    (verify commands run offline; harness runs keep host net, so the headroom proxy on
    127.0.0.1 stays reachable). auth=True (harness only) applies the harness profile:
    its exact files and, for the pinned chela arms, the chela binary read-only — never
    settings.json, hooks, CLAUDE.md, commands/ or skills/, so a sandboxed agent cannot
    poison future host sessions (security review PR#7 High #1)."""
    home = os.path.expanduser("~")
    cmd = ["bwrap", "--die-with-parent",
           "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup"]
    if not net:
        cmd += ["--unshare-net"]
    cmd += ["--ro-bind", "/usr", "/usr",
            "--ro-bind", "/etc", "/etc",]
    resolv = os.path.realpath("/etc/resolv.conf")
    if net and os.path.exists(resolv) and resolv != "/etc/resolv.conf":
        cmd += ["--ro-bind", resolv, resolv]   # /etc/resolv.conf is a symlink into /run on systemd hosts
    cmd += [
            "--proc", "/proc", "--dev", "/dev",
            "--tmpfs", "/tmp",
            "--tmpfs", home]
    for d in ("/lib", "/lib64", "/bin", "/sbin"):
        if os.path.islink(d):
            cmd += ["--symlink", os.readlink(d), d]
        elif os.path.isdir(d):
            cmd += ["--ro-bind", d, d]
    cmd += ["--new-session"]  # close TIOCSTI terminal-injection vector
    profile = HARNESS_PROFILES.get(harness, DEFAULT_PROFILE) if auth else DEFAULT_PROFILE
    ro = list(profile["ro"])
    if profile.get("ro_chela_bin"):
        if not chela_bin:
            raise ValueError(f"{harness} needs --chela-bin")
        ro.append(chela_bin)
    for m in ro:
        pth = os.path.expanduser(m)
        if os.path.exists(pth):
            cmd += ["--ro-bind", pth, pth]
    if auth:
        for m in profile["rw"]:
            pth = os.path.expanduser(m)
            if os.path.exists(pth):
                cmd += ["--bind", pth, pth]
    kind = profile.get("staged_auth") if auth else None
    if kind:
        if not auth_stage:
            raise ValueError(f"{harness} needs a staged auth dir (stage_auth)")
        sub, dst = STAGE_LAYOUT[kind]
        cmd += ["--bind", os.path.join(str(auth_stage), sub), os.path.join(home, dst)]
    if auth and harness == "codex-openai":
        cmd += ["--dir", CODEX_OPENAI_HOME]  # fresh writable dir on the sandbox's /tmp tmpfs
    for pth in extra_ro:
        cmd += ["--ro-bind", str(pth), str(pth)]
    cmd += ["--bind", str(workdir), str(workdir), "--chdir", str(workdir)]
    return cmd + list(inner)

def sandbox_available():
    return shutil.which("bwrap") is not None

NO_SANDBOX = False
METRIC_EVENTS = {"result", "system", "process_start", "process_end", "subagent_start", "subagent_end", "error"}

class EnvMissing(Exception):
    pass

def arm_env(harness, ctx, environ=None):
    """harness_env() plus the arm's env_pass vars and turn cap. Raises EnvMissing(name)
    for an unset or empty env_pass var."""
    environ = os.environ if environ is None else environ
    meta = ARM_META.get(harness, {})
    env = harness_env()
    for name in meta.get("env_pass", []):
        if not environ.get(name):
            raise EnvMissing(name)
        env[name] = environ[name]
    if meta.get("chela_home"):  # the sandbox path the codex-auth dir is bound at
        env["CHELA_HOME"] = os.path.join(env["HOME"], ".chela")
    if harness == "codex-sol":  # codex honours CODEX_HOME (codex-rs/utils/home-dir find_codex_home)
        env["CODEX_HOME"] = os.path.join(env["HOME"], ".codex")
    if harness == "codex-openai":
        env[CODEX_KEY] = env.pop(OPENAI_KEY)
        env["CODEX_HOME"] = CODEX_OPENAI_HOME
    if meta.get("metrics") == "chela":
        env["CHELA_MAX_ITERATIONS"] = str(ctx["cap"])  # chela's turn cap; CC gets --max-turns
    return env

def build_run_cmd(harness, prompt, workdir, ctx, environ=None):
    """The one place a run's argv and env are made, so the fairness test checks what
    run_one executes."""
    env = arm_env(harness, ctx, environ)
    cmd = HARNESSES[harness](prompt, ctx)
    if harness != "dummy" and not NO_SANDBOX:
        if not sandbox_available():
            raise RuntimeError("bwrap not available — real harnesses require the OS sandbox (issue #3)")
        cmd = sandbox_cmd(cmd, workdir, net=True, auth=True, harness=harness,
                          chela_bin=ctx.get("chela_bin"), auth_stage=ctx.get("auth_stage"))
    if ctx.get("nice"):
        cmd = ["nice", "-n", str(ctx["nice"])] + cmd
    return cmd, env

def read_load1():
    return os.getloadavg()[0]

def wait_for_load(load_max, wait_max, read=None, sleep=time.sleep, log=None):
    """Wait while the 1-min loadavg is above load_max. Returns (ok, last_load); ok is False
    once wait_max seconds have been spent waiting and the load is still above the bar. log, if
    given, is called once when a wait starts and once on a skip (a wait can last 30 minutes)."""
    read = read or read_load1
    log = log or (lambda msg: None)
    waited = 0.0
    load = read()
    if load > load_max:
        log(f"load1 {load:.2f} > {load_max}: waiting up to {wait_max:.0f}s")
    while load > load_max:
        if waited >= wait_max:
            log(f"load1 {load:.2f} still > {load_max} after {waited:.0f}s: skipping this run")
            return False, load
        step = min(30.0, wait_max - waited)
        sleep(step)
        waited += step
        load = read()
    return True, load

def plan_runs(tasks, harnesses, reps):
    """rep -> task -> harness, so host load and API drift hit every arm alike."""
    return [(rep, t, h) for rep in range(1, reps + 1) for t in tasks for h in harnesses]

def harness_identity(binary):
    """sha256 + `--version` of the binary an arm runs, recorded in every record."""
    out = {}
    path = shutil.which(binary) if os.sep not in binary else binary
    if not path or not os.path.isfile(path):
        return {"harness_version_error": f"not found: {binary}"}
    path = os.path.realpath(path)
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
    except OSError as e:
        return {"harness_version_error": f"unreadable: {type(e).__name__}"}
    out["harness_sha256"] = h.hexdigest()
    try:  # outside the sandbox, so with the scrubbed env, never the operator's (#776)
        v = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=30,
                           env=harness_env(), errors="replace")
    except (OSError, subprocess.TimeoutExpired) as e:
        out["harness_version_error"] = type(e).__name__
        return out
    # scrubbed whole before a line is picked: a value split over lines is seen, never cut (#776)
    lines = scrub(v.stdout or v.stderr).strip().splitlines()
    if v.returncode != 0:  # a failing --version is no identity, whatever it printed (#776)
        out["harness_version_error"] = f"exit{v.returncode}"
    elif not lines:
        out["harness_version_error"] = "empty_output"
    else:
        out["harness_version"] = redact_then_clip(lines[0], 200)
    return out

# Larger reported counts or costs are malformed: 10**400 would overflow float arithmetic (#774).
NUM_MAX = 10 ** 15

def _int(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= NUM_MAX else None

def _num(v):
    """A non-negative finite number up to NUM_MAX, else None. inf/nan would make the record
    unserializable."""
    if not isinstance(v, (int, float)) or isinstance(v, bool) or v < 0:
        return None
    if isinstance(v, float) and not math.isfinite(v):
        return None
    return v if v <= NUM_MAX else None

def extract_metrics(kind, events, secrets=None):
    """Copy tokens/cost from the harness's own final event. A missing source event or
    field leaves the field ABSENT and sets metrics_missing — never a 0 stand-in."""
    last = {}
    sub_costs, sub_missing, pending = [], 0, set()
    for ev in events:
        t = ev.get("type")
        call_id = ev.get("call_id")
        if t == "subagent_start":
            if isinstance(call_id, str) and call_id:
                pending.add(call_id)
            else:
                sub_missing += 1
        elif t == "subagent_end":
            if isinstance(call_id, str):
                pending.discard(call_id)
            c = _num(ev.get("cost_usd"))
            if c is None:
                sub_missing += 1
            else:
                sub_costs.append(c)
        elif t == "system" and ev.get("subtype") == "init":
            last["init"] = ev
        elif t:
            last[t] = ev
    m = {}
    if kind == "cc":
        init, src, src_name = last.get("init"), last.get("result"), "result"
        if init:
            for key, field in (("mcp_servers", "mcp_server_count"), ("skills", "skill_count")):
                if isinstance(init.get(key), list):
                    m[field] = len(init[key])
                elif key in init:  # present but not a list: say so, never just drop it
                    m.setdefault("init_malformed", []).append(key)
            if isinstance(init.get("model"), str):
                m["model_reported"] = redact_then_clip(init["model"], 80, secrets)
        cost_key, calls_key, calls_kind = "total_cost_usd", "num_turns", "num_turns"
    else:
        start = last.get("process_start") or {}
        for field in ("mcp_server_count", "skill_count"):
            if _int(start.get(field)) is not None:
                m[field] = start[field]
        if isinstance(start.get("model"), str):
            m["model_reported"] = redact_then_clip(start["model"], 80, secrets)
        src, src_name = last.get("process_end"), "process_end"
        cost_key, calls_key, calls_kind = "total_cost_usd", None, "provider_responses"
        if sub_costs:
            total = round(sum(sub_costs), 6)
            if total <= NUM_MAX:
                m["subagent_cost_usd"] = total
            else:  # each value was in range, their sum is not: malformed, never written (#1029)
                sub_missing += len(sub_costs)  # every dropped event, not one (#1061)
        sub_missing += len(pending)
        if sub_missing:
            m["subagent_cost_missing"] = sub_missing
    # Empty config is part of the fair-arms invariant. MCP servers are the config signal;
    # a skill count > 0 is normal (Claude Code bundles skills).
    if "mcp_server_count" not in m:
        m["config_unverified"] = True
    elif m["mcp_server_count"] > 0:
        m["config_not_empty"] = True
    if src is None:
        m["metrics_missing"] = True
        return m
    m["metrics_source"] = src_name
    usage = src.get("usage") if isinstance(src.get("usage"), dict) else {}
    tokens = {short: _int(usage.get(long)) for short, long in (
        ("input", "input_tokens"), ("output", "output_tokens"),
        ("cache_read", "cache_read_input_tokens"),
        ("cache_creation", "cache_creation_input_tokens"))}
    if all(v is not None for v in tokens.values()):
        m["tokens"] = tokens
        denom = tokens["input"] + tokens["cache_read"] + tokens["cache_creation"]
        # None, not absent, when there is no input at all: undefined is not missing
        m["cache_hit_pct"] = round(100.0 * tokens["cache_read"] / denom, 1) if denom else None
    if _num(src.get(cost_key)) is not None:
        m["cost_usd"] = src[cost_key]
    if kind == "cc" and isinstance(src.get("permission_denials"), list):
        m["permission_denials"] = len(src["permission_denials"])  # acceptEdits check (#774)
    calls = _int(src.get(calls_key)) if calls_key else _int(usage.get("calls"))
    if calls is not None:
        m["api_calls"], m["api_calls_kind"] = calls, calls_kind
    if kind == "chela":
        for field in ("usage_missing_calls", "unpriced_calls"):
            if _int(usage.get(field)) is not None:
                m[field] = usage[field]
            elif field in usage:
                m["metrics_missing"] = True  # not a plain count: nothing says the totals are whole
        # Calls with no usage block or no price make the totals an undercount.
        if m.get("usage_missing_calls") or m.get("unpriced_calls"):
            m["metrics_partial"] = True
            m["metrics_missing"] = True
    if "tokens" not in m or "cost_usd" not in m or "api_calls" not in m:
        m["metrics_missing"] = True
    return m

CODEX_USAGE_KEYS = ("input_tokens", "cached_input_tokens", "output_tokens")


def codex_usage(turns, *, partial=False):
    """Sum usage from completed turns. Only the API-key arm keeps partial totals for charging."""
    total = dict.fromkeys(CODEX_USAGE_KEYS, 0)
    metered = 0
    for u in turns:
        if (not isinstance(u, dict) or any(_int(u.get(k)) is None for k in CODEX_USAGE_KEYS)
                or u["cached_input_tokens"] > u["input_tokens"]
                or (partial and not u["input_tokens"])):  # a paid turn always has input
            if partial:
                continue
            return None
        metered += 1
        for k in CODEX_USAGE_KEYS:
            total[k] += u[k]
    return {**total, "turns": metered} if metered else None


# USD per million tokens, standard tier, and long-prompt rates: chela-context/src/usage.rs
# (builtin gpt-6.1-terra pricing and TERRA_LONG_PROMPT_TOKENS).
TERRA_INPUT_RATE, TERRA_OUTPUT_RATE = 1.00, 5.00
TERRA_CACHE_WRITE_RATE, TERRA_CACHE_READ_RATE = 1.25, 0.05
TERRA_LONG_PROMPT_TOKENS = 272_000
TERRA_LONG_INPUT_MULT, TERRA_LONG_OUTPUT_MULT = 2, 1.5


def codex_tokens_only(ev):
    """True for the events of a run that the token counts fully price. Any other event or item
    (a helper agent, a web search, an MCP call, a warning, a new type) may cost more."""
    if ev.get("type") in ("thread.started", "turn.started", "turn.completed"):
        return True
    item = ev.get("item")
    return (ev.get("type") in ("item.started", "item.updated", "item.completed")
            and isinstance(item, dict) and item.get("type") in (
                "agent_message", "reasoning", "command_execution", "file_change", "todo_list"))


def codex_cost_estimate(usage):
    if not usage or any(_int(usage.get(k)) is None for k in CODEX_USAGE_KEYS):
        return None
    total, cached, output = (usage[k] for k in CODEX_USAGE_KEYS)
    if total == 0 or cached > total:
        return None
    # Cached reads are included in total input; conservatively price all other input as writes.
    inp = ((total - cached) * max(TERRA_INPUT_RATE, TERRA_CACHE_WRITE_RATE)
           + cached * TERRA_CACHE_READ_RATE)
    output_cost = output * TERRA_OUTPUT_RATE
    if total > TERRA_LONG_PROMPT_TOKENS:  # no per-call sizes: price the entire run at the upper tier
        inp *= TERRA_LONG_INPUT_MULT
        output_cost *= TERRA_LONG_OUTPUT_MULT
    return (inp + output_cost) / 1_000_000


def run_cost(rec):
    """Return the usable cost (even if partial) and whether it is complete."""
    if rec["harness"] == "codex-openai":
        estimate = _num(rec.get("cost_estimated_usd"))
        cost = estimate if estimate is not None else codex_cost_estimate(rec.get("codex_usage"))
        complete = estimate is not None
    else:
        parent = _num(rec.get("cost_usd"))
        helpers = _num(rec.get("subagent_cost_usd", 0))
        cost = Decimal(str(parent or 0)) + Decimal(str(helpers or 0))
        complete = parent is not None and helpers is not None
        if rec["harness"] == "chela-openai":  # chela always writes this one (unpriced_calls only when > 0)
            complete = complete and "usage_missing_calls" in rec
    complete = (complete and rec.get("harness_exit_code", 0) == 0
                and rec.get("harness_reported_exit_code", 0) == 0
                and rec.get("stream_data_complete") is not False and not any(rec.get(k) for k in (
                    "error", "timed_out", "harness_error", "metrics_missing", "metrics_partial",
                    "stream_parse_errors", "stream_drain_error", "usage_missing_calls", "unpriced_calls",
                    "subagent_cost_missing")))
    return cost, complete


def cost_unpriced_expected(m):
    """True when the ONLY thing wrong with a chela-codex record's metrics is that every call was
    unpriced (the model has no entry in chela's price table): tokens and calls are present, no
    call lacked usage, no subagent cost is missing. Anything else keeps the record weakened."""
    calls = m.get("api_calls")
    return (isinstance(m.get("tokens"), dict) and isinstance(calls, int) and calls > 0
            and m.get("unpriced_calls") == calls and not m.get("usage_missing_calls")
            and not m.get("subagent_cost_missing") and not m.get("init_malformed"))

def harness_outcome(kind, events, secrets=None):
    """What the harness itself said about how it ended: a fatal `error` event, Claude
    Code's result.is_error/subtype, chela's process_end.exit_code."""
    o = {}
    last = {}
    for ev in events:
        t = ev.get("type")
        if t == "error" and ev.get("fatal") is True:
            o["harness_error"] = f"error:{redact_then_clip(str(ev.get('code') or 'fatal'), 60, secrets)}"
        elif t in ("result", "process_end"):
            last[t] = ev
    if kind == "cc" and "result" in last:
        res = last["result"]
        subtype = res.get("subtype")
        if res.get("is_error") is True or (isinstance(subtype, str) and subtype != "success"):
            o["harness_error"] = f"result:{redact_then_clip(str(subtype), 60, secrets)}"
    if kind == "chela" and "process_end" in last:
        ec = last["process_end"].get("exit_code")
        if isinstance(ec, int) and not isinstance(ec, bool):
            o["harness_reported_exit_code"] = ec
            if ec != 0 and "harness_error" not in o:
                o["harness_error"] = f"exit_code:{ec}"
    return o

def fixture_claude_files(workdir: Path):
    """`.claude/**` and CLAUDE.md paths in the fixture: common to every arm, recorded so a
    report can say what project-level agent config the task itself ships."""
    out = []
    for p in workdir.rglob("*"):
        rel = p.relative_to(workdir)
        if p.is_file() and (".claude" in rel.parts or p.name == "CLAUDE.md"):
            out.append(str(rel))
    return sorted(out)[:50]

def snap_text(fp: Path, secrets=None) -> str:
    """Bounded, exception-safe, binary-aware read for edit_diff snapshots.
    Markers keep diffs meaningful without ever aborting the run record."""
    try:
        if fp.is_symlink():
            # NEVER follow: harness could point the watched file at any host
            # path and have unsandboxed run.py exfiltrate it into the JSONL
            return f"<symlink-not-followed:{redact_then_clip(os.readlink(fp), 120, secrets)}>\n"
        if not fp.exists() or not fp.is_file():
            return ""
        size = fp.stat().st_size
        if size > DIFF_MAX_BYTES:  # pre-read bound: never materialize huge files
            h = hashlib.sha256()
            with fp.open("rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
            return f"<too-large:{size}B:{h.hexdigest()[:8]}>\n"
        raw = fp.read_bytes()
        if b"\x00" in raw[:8192]:
            return f"<binary:{hashlib.sha256(raw).hexdigest()[:8]}>\n"
        return raw.decode("utf-8", errors="replace")
    except OSError as e:
        return f"<unreadable:{type(e).__name__}>\n"

def tree_hashes(root: Path) -> dict:
    """Chunked (never whole-file-in-memory), size-bounded; symlinks tracked as
    entries (target-hash) so agent-created symlinks show up in scope diffs. A directory the walk
    cannot list, or an entry that cannot be examined, is an `unreadable:<ErrorName>` entry: the
    run may have made it, and it must not fall outside the scope check."""
    entries = {}

    def _walk_error(e):
        # e.filename is the directory os.walk could not list; its contents are unknown
        try:
            rel = str(Path(e.filename).relative_to(root)) if e.filename else "."
        except ValueError:
            rel = str(e.filename)
        entries[rel] = f"unreadable:{type(e).__name__}"

    for dirpath, dirnames, filenames in os.walk(root, onerror=_walk_error):
        if not dirnames and not filenames and Path(dirpath) != root:
            # an empty directory is an entry: a run may create one (#1061); an unreadable one
            # is recorded by _walk_error instead (os.walk reports it with no names)
            rel = str(Path(dirpath).relative_to(root))
            entries.setdefault(rel, "dir:empty")
        for name in dirnames + filenames:
            p = Path(dirpath) / name
            rel = str(p.relative_to(root))
            try:
                st = os.lstat(p)
            except OSError as e:
                entries[rel] = f"unreadable:{type(e).__name__}"
                continue
            if stat.S_ISLNK(st.st_mode):
                entries[rel] = "symlink:" + hashlib.sha256(os.readlink(p).encode()).hexdigest()[:16]
                continue
            if stat.S_ISDIR(st.st_mode):
                # the mode is an entry of its own (`rel/`); _changed_entries counts it only when the
                # directory exists on both sides (a new directory is carried by its files) (#1070)
                entries[rel + "/"] = f"dirmode:{stat.S_IMODE(st.st_mode):o}"
                continue
            if not stat.S_ISREG(st.st_mode):
                # a fifo or socket: an entry, never opened (a read-open could block); #1070
                entries[rel] = f"special:{stat.S_IFMT(st.st_mode):o}"
                continue
            h = hashlib.sha256()
            try:  # an unreadable file is an entry, not an exception: the agent may have made it
                # open without following a symlink and without blocking, then fstat the fd: a file the
                # agent swapped for a FIFO (or a link to one) between the lstat and here is a
                # `special:` entry, not a hang (B31, #1070)
                fd = os.open(p, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
            except OSError as e:
                entries[rel] = ("special:swapped" if e.errno == errno.ELOOP
                                else f"unreadable:{type(e).__name__}")
                continue
            try:
                fst = os.fstat(fd)
                if not stat.S_ISREG(fst.st_mode):
                    os.close(fd)
                    entries[rel] = f"special:{stat.S_IFMT(fst.st_mode):o}"
                    continue
                size = fst.st_size
                with os.fdopen(fd, "rb") as fh:
                    if size > TREE_HASH_MAX:
                        # head + size + mtime_ns: a full read of a file this large on every scope check
                        # is too slow, and head+size alone misses an in-place edit past the head. An
                        # mtime-only touch of such a file reads as a change: rare, and it fails closed.
                        h.update(fh.read(65536))
                        h.update(f"{size}:{fst.st_mtime_ns}".encode())
                    else:
                        for chunk in iter(lambda: fh.read(65536), b""):
                            h.update(chunk)
            except OSError as e:
                entries[rel] = f"unreadable:{type(e).__name__}"
                continue
            entries[rel] = h.hexdigest()
    return entries

def _changed_entries(pre: dict, post: dict, exempt=None) -> set:
    """Entries whose hash differs between two tree_hashes. A `dir:empty` entry that stopped being
    empty (a file arrived) or became empty (its files were deleted) is not a change of its own:
    the files carry it. With `exempt` (a predicate on a path) only a non-exempt child carries it: a
    directory that gained or lost nothing but `__pycache__` still changed (#1070). A `rel/` dirmode
    entry is a change only when both trees have it."""
    def carried(f, tree):
        return any(k.startswith(f + "/") and not k.endswith("/") and not (exempt and exempt(k))
                   for k in tree)
    diff = set()
    for f in set(pre) | set(post):
        a, b = pre.get(f), post.get(f)
        if a == b:
            continue
        if f.endswith("/") and (a is None or b is None):
            continue
        if a == "dir:empty" and carried(f, post):
            continue
        if b == "dir:empty" and carried(f, pre):
            continue
        diff.add(f)
    return diff

def _rmtree_unlocked(path: Path):
    """Remove a disposable tree even if the run left directories it cannot list or delete from:
    restore the owner's rwx on every real directory first (after the tree was examined). A symlink
    is never followed or chmod-ed, so nothing outside the tree is touched. If the path still
    exists afterwards (a failure the owner's chmod cannot fix) one warning line goes to stderr:
    the cleanup is best-effort, not guaranteed."""
    def unlock(q):
        """chmod a real directory to give its owner rwx; True when a mode was changed."""
        try:
            st = os.lstat(q)
            if stat.S_ISDIR(st.st_mode) and (st.st_mode & 0o700) != 0o700:
                os.chmod(q, stat.S_IMODE(st.st_mode) | 0o700)
                return True
        except OSError:
            pass
        return False
    unlock(path)
    # a locked parent hides its children from the walk: repeat until nothing new is revealed
    # (bounded by tree depth)
    for _ in range(64):
        locked = False
        for dp, dns, _f in os.walk(path, onerror=lambda e: None):
            for d in dns:
                q = os.path.join(dp, d)
                if not os.path.islink(q) and unlock(q):
                    locked = True
        if not locked:
            break
    shutil.rmtree(path, ignore_errors=True)
    if os.path.lexists(path):
        _say(f"WARNING: could not remove the temporary tree {path}; remove it by hand", file=sys.stderr)

# FIXTURE_DIGEST_VERSION (fixture_version.py) names the algorithm of fixture_digest below.
FIXTURE_HASH_MAX = 1024 * 1024 * 1024  # total bytes read for the fixture identity


def fixture_digest(root: Path):
    """(sha256, None) over every entry, streamed: each file's full content and executable bits,
    each directory (empty ones too: copytree recreates them and a task can see them), each
    symlink's target. The fairness identity (chela#777) cannot use tree_hashes, whose large-file
    hash reads only the head and size. When an entry cannot be read or the fixture exceeds
    FIXTURE_HASH_MAX, (None, reason): no identity is better than one two different fixtures could
    share. Each entry is one JSON array, so the stream has no ambiguous joins."""
    total, h = 0, hashlib.sha256()
    for p in sorted(root.rglob("*"), key=lambda q: str(q.relative_to(root))):
        rel = str(p.relative_to(root))
        if p.is_symlink():
            h.update(json.dumps(["symlink", rel, os.readlink(p)]).encode())
            continue
        try:
            mode = p.stat().st_mode
        except OSError as e:
            return None, f"unreadable:{type(e).__name__}"
        if stat.S_ISDIR(mode):
            h.update(json.dumps(["dir", rel]).encode())
            continue
        if not stat.S_ISREG(mode):  # a fifo or socket: copytree would fail on it anyway
            h.update(json.dumps(["other", rel, stat.S_IFMT(mode)]).encode())
            continue
        f = hashlib.sha256()
        try:
            with p.open("rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    total += len(chunk)
                    if total > FIXTURE_HASH_MAX:
                        return None, "size_cap"
                    f.update(chunk)
        except OSError as e:
            return None, f"unreadable:{type(e).__name__}"
        h.update(json.dumps(["file", rel, mode & 0o111, f.hexdigest()]).encode())
    return h.hexdigest(), None


TASK_DIGEST_KEYS = ("prompt", "verify_cmd", "verify_script", "verify_ast", "allowed_edits", "fixture")


def ast_sources_sha256(root: Path) -> str:
    """sha256 over the whole AST verifier package (every file under verify_ast/, subpackages included,
    relative path and bytes; bytecode caches excluded) and the wheel pin file: a changed rule, a changed
    parser or a changed data file changes the task identity, as a changed verify_script does."""
    h = hashlib.sha256()
    # an OSError propagates: run_one fails the run (infra error), as for an unreadable verify_script;
    # the error name is never hashed into the identity (B29, chela#1112). A missing package or one with
    # no .py file is the same failure, not an empty hash.
    pkg = root / "verify_ast"
    srcs = sorted(f for f in pkg.rglob("*") if f.is_file() and "__pycache__" not in f.parts)
    if not any(f.suffix == ".py" for f in srcs):
        raise FileNotFoundError(f"no verifier sources under {pkg}")
    for f in srcs + [root / "ast-wheels.sha256"]:
        h.update(str(f.relative_to(root)).encode() + b"\0" + f.read_bytes() + b"\0")
    return h.hexdigest()


def task_digest(task: dict, bench_root: Path = None) -> str:
    """What makes two runs the same task (chela#777): prompt, verify command, verify script
    (path and content: the grader), allowed edits and fixture path. The fixture's content is
    fixture_sha256."""
    ident = {k: task.get(k) for k in TASK_DIGEST_KEYS}
    vs = task.get("verify_script")
    if vs:
        root = bench_root or Path(__file__).resolve().parent
        try:
            ident["verify_script_sha256"] = hashlib.sha256((root / vs).read_bytes()).hexdigest()
        except OSError as e:  # run_one fails the run on it later; the digest still differs
            ident["verify_script_sha256"] = f"unreadable:{type(e).__name__}"
    if task.get("verify_ast"):
        ident["verify_ast_sha256"] = ast_sources_sha256(bench_root or Path(__file__).resolve().parent)
    blob = json.dumps(ident, sort_keys=True, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()


FALLBACK_MARKER = "VERDICT-FALLBACK: "
# chela's own stderr lines about a billed call that its usage does not hold, or about that usage
CHELA_COST_DOUBT = (b"[compact]", b"provider warning", b"provider cached_tokens")
# control characters (newline and tab kept) and bidi / zero-width controls: a verify script prints what it
# likes, and the detail is shown in a terminal and a report
UNSAFE_CHARS_RE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2064"
                             "\u2066-\u2069\u2028\u2029\ufeff]")


def _fallback_note(stderr_text, rc):
    """A note for the detail of a no-marker verify. SCRIPT_WRAPPER prints `VERDICT-FALLBACK: accept|reject`
    on stderr when it could not write the real marker (the script closed the saved fd). stderr is shared
    with the script and everything it starts, so the line is unauthenticated: it is recorded for a reader and
    never changes the verdict, which stays VERIFY_ERROR (never a PASS, never a quiet reject; #1122). Only the
    last such line is compared with the exit code: a script that forges earlier ones cannot move the note."""
    seen = [l[len(FALLBACK_MARKER):].strip() for l in stderr_text.splitlines() if l.startswith(FALLBACK_MARKER)]
    if not seen:
        return ""
    want = {0: "accept", 1: "reject"}.get(rc)
    if seen[-1] == want:
        return f"; unauthenticated fallback marker on stderr: {want} (not trusted)"
    return "; unauthenticated fallback marker on stderr disagrees with the exit code (not trusted)"


def _verdict(v, secrets, timed_out, stalls, sandboxed=True):
    """(verify, passed, detail) from a finished marker-printing verifier (verify_ast or the
    verify_script wrapper). Exit 0 / 1 is a verdict only with its own marker as the first stdout line:
    a bwrap or interpreter failure that exits 1 is no verdict, never a quiet reject (B26, B29). A
    VERIFY_ERROR always carries `no verdict marker; exit code <rc>` in its detail. An unsandboxed run
    keeps only the last output line (the exception class and message): the full stderr could hold
    workdir content."""
    vout = v.stdout.decode("utf-8", errors="replace")
    verr = v.stderr.decode("utf-8", errors="replace")
    detail = UNSAFE_CHARS_RE.sub("", (vout + verr)).strip()  # no ESC / bidi from a script that can print anything
    if not sandboxed:
        lines = [l for l in (verr if verr.strip() else vout).splitlines() if l.strip()]
        detail = UNSAFE_CHARS_RE.sub("", lines[-1]).strip() if lines else ""
    marker = {0: "VERDICT: accept", 1: "VERDICT: reject"}.get(v.returncode)
    if marker and vout.startswith(marker):
        detail = redact_then_clip(detail, VERIFY_DETAIL_CLIP, secrets) if detail else None
        return ("exit0" if v.returncode == 0 else "exit1",
                (v.returncode == 0) and not timed_out and stalls == 0, detail)
    head = f"no verdict marker; exit code {v.returncode}"
    head += _fallback_note(verr, v.returncode)
    if detail:
        head += ": " + redact_then_clip(detail, max(VERIFY_DETAIL_CLIP - len(head) - 2, 1), secrets)
    return "VERIFY_ERROR", False, head  # inconclusive for the report, never a quiet fail


REAP_WAIT = 2.0
REAP_ERR_ALIVE = "group still alive after SIGKILL"
TREE_CHANGED_MAX = 10


def _group_states(pgid):
    """Process states (R, S, Z, ...) of every member of process group `pgid` from /proc, or None when
    /proc cannot be read (not Linux). A zombie answers signal 0 until its parent reaps it."""
    states = []
    try:
        names = os.listdir("/proc")
    except OSError:
        return None
    for n in names:
        if not n.isdigit():
            continue
        try:
            rest = Path(f"/proc/{n}/stat").read_text().rsplit(")", 1)[1].split()
        except (OSError, IndexError):
            continue  # gone, or not readable: not a member we can see
        if len(rest) > 2 and rest[2] == str(pgid):  # state, ppid, pgrp
            states.append(rest[0])
    return states


def _group_dead(pgid):
    """True when no live member is left: signal 0 says ESRCH, or every remaining member is a zombie."""
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return True
    except OSError:
        return False
    states = _group_states(pgid)
    return states is not None and all(st == "Z" for st in states)


def _kill_group(pid):
    """SIGKILL group `pid` from the poll loop (timeout or stall); a group that is already gone is fine
    and any other failure is left for reap_group to record. Never signals our own group or a pid <= 1."""
    if type(pid) is not int or pid <= 1 or pid == os.getpgrp():
        return
    try:
        os.killpg(pid, signal.SIGKILL)
    except OSError:
        pass


def reap_group(pid, wait=REAP_WAIT, clock=time.monotonic, sleep=time.sleep):
    """SIGKILL the harness's process group once the harness has been waited for, so a detached child
    cannot keep writing into the tree after it is hashed (chela#1127), then wait up to `wait` seconds for
    the group to be gone. The harness is started with start_new_session=True, so its group id is its pid.
    Returns (err, reaped): err is None or a short text for the weakening `killpg_error` key (killpg failed,
    or members were still alive after the wait); reaped is True when SIGKILL reached live members. Never
    signals our own group or a pid <= 1, never raises. Residual risk: a pid reused by another group
    between the harness exit and this call."""
    if type(pid) is not int or pid <= 1 or pid == os.getpgrp():
        return f"refused: not a child group id ({pid!r})", False
    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        return None, False
    except OSError as e:  # EPERM: a member changed identity; the run is weakened, not dropped
        return f"{type(e).__name__}[{e.errno}]: {e}", False
    end = clock() + wait
    while not _group_dead(pid):
        if clock() >= end:
            return REAP_ERR_ALIVE, True
        sleep(0.05)
    return None, True


def tree_changed_after_hash(post, late, exempt):
    """(paths, count): non-exempt entries that differ between the scope-check hash and the hash taken
    just before verify, paths sanitised and capped. Empty when a detached child wrote nothing."""
    changed = sorted(f for f in _changed_entries(post, late, exempt) if not exempt(f))
    shown = [UNSAFE_CHARS_RE.sub("", f)[:120] for f in changed[:TREE_CHANGED_MAX]]
    return shown, len(changed)


def run_one(task: dict, harness: str, fixture_root: Path, ctx: dict) -> dict:
    rec = {"run_id": f"{task['id']}-{harness}-r{ctx['rep']}-{int(time.time())}", "task_id": task["id"],
           "harness": harness, "rep": ctx["rep"], "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
           "turn_cap": ctx["cap"], "task_sha256": task_digest(task)}
    secrets = ctx.get("secrets") or {}  # env_pass values: redacted at every clip site (#776)
    meta = ARM_META.get(harness)
    if meta:
        rec["model"] = meta["model"]
        rec["baseline"] = meta.get("baseline", True)
        rec.update(ctx.get("identity") or {})
    elif harness == "codex-sol":  # binary identity and the pinned -m id
        rec.update(ctx.get("identity") or {})
        rec["model"] = PAIR_MODEL
    if harness in {"codex-sol", "codex-openai"}:
        rec["metrics_unavailable"] = True  # no reported model or measured cost
    if harness in NO_TURN_CAP_ARMS:  # codex exec has no turn-cap flag: say so, never claim one
        rec["turn_cap"], rec["turn_cap_unsupported"] = None, True
    rec["sandbox"] = harness != "dummy" and not NO_SANDBOX
    if "load1" in ctx:
        rec["load1_at_start"] = ctx["load1"]
    try:  # env check first: a missing var means no workdir and no subprocess at all
        arm_env(harness, ctx)
    except EnvMissing as e:
        rec["error"], rec["passed"] = f"env_missing:{e}", False
        return rec
    workdir = Path(tempfile.mkdtemp(prefix=f"chela-bench-{task['id']}-"))
    staged = None  # (stage dir, real auth file, its token paths) of a paired arm
    proc, group_reaped = None, False
    try:
        if harness in PAIRED_ARMS:
            staged = stage_auth(harness)
            ctx = {**ctx, "auth_stage": staged[0]}
        fixture = task.get("fixture")
        if fixture:
            root = fixture_root.resolve()
            src = (root / fixture).resolve()
            if not src.is_relative_to(root):
                raise ValueError(f"fixture escapes fixture-root: {fixture}")
            for pth in src.rglob("*"):
                if pth.is_file() and not pth.is_symlink() and pth.stat().st_nlink > 1:
                    raise ValueError(f"fixture contains hardlinked file: {pth}")
            shutil.copytree(src, workdir, dirs_exist_ok=True, symlinks=True)
            wroot = workdir.resolve()
            for pth in workdir.rglob("*"):
                if pth.is_symlink() and not pth.resolve().is_relative_to(wroot):
                    raise ValueError(f"fixture symlink escapes workdir: {pth}")
            gitdir = workdir / ".git"
            if gitdir.exists():
                git_env = host_helper_env()
                names = subprocess.run(["git", "-C", str(workdir), "remote"],
                                       capture_output=True, text=True, env=git_env).stdout.split()
                for n in names:
                    subprocess.run(["git", "-C", str(workdir), "remote", "remove", n],
                                   capture_output=True, env=git_env)
                shutil.rmtree(gitdir / "hooks", ignore_errors=True)
                subprocess.run(["git", "-C", str(workdir), "config", "--unset-all",
                                "credential.helper"], capture_output=True, env=git_env)
                subprocess.run(["git", "-C", str(workdir), "config", "core.hooksPath",
                                "/dev/null"], capture_output=True, env=git_env)
        pre_hashes = tree_hashes(workdir)
        rec["fixture_sha256"], why = fixture_digest(workdir)
        if rec["fixture_sha256"] is not None:
            rec["fixture_digest_version"] = FIXTURE_DIGEST_VERSION
        if why:
            rec["fixture_hash_incomplete"] = why
        rec["fixture_claude_files"] = fixture_claude_files(workdir)
        watched = list(task.get("allowed_edits") or [])
        pre_snap = {}
        for f in watched:
            pre_snap[f] = snap_text(workdir / f, secrets)
        timeout = int(task.get("timeout_secs", 1800))
        rec["task_timeout_secs"] = timeout
        cmd, env = build_run_cmd(harness, task["prompt"], workdir, ctx)
        t0 = time.time()
        stalls, timed_out = 0, False
        proc = subprocess.Popen(cmd, cwd=workdir, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True)
        # from here the harness may have done work: a later failure is a counted fail, never
        # an exclusion (chela#777 item 6), so the record says so before anything else can fail
        rec["harness_started"] = True
        os.set_blocking(proc.stdout.fileno(), False)
        err_reader = _StderrReader(proc.stderr, STREAM_MAX_BYTES)  # stderr apart from stdout (B34)
        err_reader.start()
        last_output = time.time()
        stream_chunks = []
        stream_total = 0
        stream_truncated = False
        while proc.poll() is None:
            chunk = proc.stdout.read() or b""
            now = time.time()
            if chunk:
                if stream_total < STREAM_MAX_BYTES:
                    stream_chunks.append(chunk)
                    stream_total += len(chunk)
                else:
                    stream_truncated = True
                last_output = now
            if now - t0 > timeout:
                _kill_group(proc.pid); timed_out = True; break
            last_output = max(last_output, err_reader.last_activity)  # stderr output is activity too
            if now - last_output > STALL_TIMEOUT:
                stalls += 1; _kill_group(proc.pid); break
            time.sleep(1)
        proc.wait()
        rec["harness_exit_code"] = proc.returncode  # negative = killed by that signal
        killpg_err, reaped = reap_group(proc.pid)  # a detached child must not outlive the run (#1127)
        group_reaped = True
        if killpg_err:
            rec["killpg_error"] = killpg_err  # weakens: a child may still be writing
        if reaped:
            rec["killpg_reaped"] = True  # information: live members were killed
        # Drain bytes written during the last sleep interval before process exited.
        # Keep non-blocking to avoid hanging if a background child (--no-sandbox) holds
        # the write end open after the main process exits.
        try:
            remainder = proc.stdout.read() or b""
            if remainder and stream_total < STREAM_MAX_BYTES:
                stream_chunks.append(remainder)
                stream_total += len(remainder)
            elif remainder:
                stream_truncated = True
        except OSError as e:
            import errno as _errno
            if e.errno != _errno.EBADF:  # EBADF = pipe already closed, expected on clean exit
                rec["stream_drain_error"] = f"{type(e).__name__}[{e.errno}]: {e}"
        rec["wall_secs"] = round(time.time() - t0, 1)
        # chela#5: preserve what the agent changed before the workdir is disposed
        diffs, withheld, kept = [], [], {}
        for f in watched:
            post_text = snap_text(workdir / f, secrets)
            if post_text != pre_snap[f]:
                # A file that holds a value once whitespace is removed, or fragments of 4+
                # characters that together cover one, is withheld whole (fail closed).
                if _exposes(_squash(post_text), secrets):
                    withheld.append(f)
                    diffs.append(f"<redacted: watched file {f} contained an env_pass value>\n")
                    continue
                kept[f] = post_text
                diffs.append("".join(difflib.unified_diff(
                    pre_snap[f].splitlines(keepends=True),
                    post_text.splitlines(keepends=True),
                    fromfile=f"a/{f}", tofile=f"b/{f}", n=3)))
        # The files kept, taken together in any order, must not cover a value either: fragments
        # spread over several files withhold every changed file's diff (#776).
        if kept and _exposes("\x00".join(map(_squash, kept.values())), secrets):
            withheld += list(kept)
            diffs = ["<redacted: the changed watched files together contained an env_pass value>\n"]
        if diffs:  # capped in serialize_record, after redaction
            rec["edit_diff"] = "".join(diffs)
        if withheld:
            rec["edit_diff_withheld"] = withheld
        rec["timed_out"] = timed_out
        rec["stall_events"] = stalls
        raw_stream = b"".join(stream_chunks)
        raw_err, err_truncated, err_incomplete = err_reader.collect()
        raw_both = raw_stream + b"\n" + raw_err
        if (harness in PAIRED_ARMS | OPENAI_ARMS and rec["harness_exit_code"] != 0 and not timed_out
                and AUTH_RE.search(auth_scan_text(raw_stream, err_reader.tail))):
            # a dead or missing login is infrastructure, not a task failure (B23): the report
            # excludes the run; the driver stops the arm after AUTH_STOP_AFTER in a row
            rec["infra_signature"], rec["error"] = "auth", "infra_error:auth"
        # a usage-error signature is only a candidate here: it becomes infra after the scope check
        # and verify, and only if the run changed nothing (F2)
        usage_candidate = (harness in USAGE_ARMS and rec["harness_exit_code"] != 0
                           and not timed_out and not stream_truncated and not err_truncated
                           and not err_incomplete
                           and len(raw_stream) + len(raw_err) < USAGE_MAX_BYTES
                           and bool(USAGE_RE.search(raw_both.decode("utf-8", errors="replace")))
                           and "infra_signature" not in rec)
        event_counts = {}
        turns_started = 0  # not bounded as event_counts is
        cost_doubt = False  # an event shows spend that the reported usage may not hold
        heartbeat_ts = []
        metric_events = []  # only the few event types extract_metrics reads
        stream_parse_errors = 0
        noise_lines, parse_samples, codex_turns, parsed_events = 0, [], [], 0
        info_lines, info_kinds = 0, {}
        stream_kind = STREAM_KIND.get(harness, "json")
        for line in ([] if stream_kind == "plain"
                     else raw_stream.decode("utf-8", errors="replace").splitlines()):
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
                kind = ev.get("type")
                parsed_events += 1
                # chela's own error event, fatal or not (a cut-off stream): a call may lack its usage.
                # A helper agent keeps such a warning in its own log, so its cost is never certain.
                if (harness == "codex-openai" and not codex_tokens_only(ev)
                        or harness == "chela-openai"
                        and kind in ("error", "turn_retry", "subagent_start", "subagent_end")):
                    cost_doubt = True
                if kind and isinstance(kind, str):
                    turns_started += kind == "turn.started"
                    # The label only: redacting `kind` itself could hide an event from the cost below.
                    label = redact_then_clip(kind, 64, secrets)  # cap key length; prevent SUT-controlled key explosion
                    if label in event_counts or len(event_counts) < 100:  # allow existing keys past cap
                        event_counts[label] = event_counts.get(label, 0) + 1
                if kind in METRIC_EVENTS:
                    metric_events.append(ev)
                if stream_kind == "jsonl" and kind == "turn.completed":
                    codex_turns.append(ev.get("usage"))
                if kind == "heartbeat" and "ts" in ev:
                    ts_val = ev["ts"]
                    # bool is a subclass of int; range clamp rejects inf/nan floats and oversized ints
                    # (math.isfinite raises OverflowError on ints outside float range; range check is exact)
                    if isinstance(ts_val, (int, float)) and not isinstance(ts_val, bool) and 0 <= ts_val <= 4e9:
                        heartbeat_ts.append(ts_val)
            except (ValueError, AttributeError, TypeError, RecursionError):
                # a plain stdout line is noise, unless it holds an event opener (a broken event)
                if stream_kind == "jsonl" and not line.startswith("{") and '{"type"' not in line:
                    noise_lines += 1  # plain text on stdout, not a broken event
                    continue
                if stream_kind == "json" and harness.startswith("chela-") and classify_info_line(line):
                    info_lines += 1  # chela's own info line, not a malformed event (B32)
                    note_info_line(info_kinds, line, secrets)
                    continue
                stream_parse_errors += 1
                if len(parse_samples) < PARSE_SAMPLES_MAX:  # which lines fail, redacted and clipped
                    parse_samples.append(redact_then_clip(line, PARSE_SAMPLE_CLIP, secrets))
        rec.update(analyze_stderr(raw_err, secrets))  # information only (B34)
        if err_truncated:
            rec["stderr_truncated"] = True
        if err_incomplete:
            rec["stderr_incomplete"] = True  # a child still held the pipe at the join timeout
        if err_reader.error:
            rec["stderr_read_error"] = err_reader.error
        if harness in OPENAI_ARMS and (err_truncated or err_incomplete or err_reader.error):
            cost_doubt = True
        if harness == "chela-openai" and any(mark in raw_err for mark in CHELA_COST_DOUBT):
            cost_doubt = True
        if event_counts:
            rec["stream_event_counts"] = event_counts
        if stream_parse_errors:
            rec["stream_parse_errors"] = stream_parse_errors
            rec["stream_parse_error_samples"] = parse_samples
        if noise_lines:
            rec["stream_noise_lines"] = noise_lines
        if info_lines:
            rec["stream_info_lines"] = info_lines
            rec["stream_info_kinds"] = info_kinds
        if stream_kind in ("json", "jsonl") and not parsed_events:  # B34: stderr noise cannot hide a dead run
            rec["stream_no_events"] = True  # a declared JSON stream that yielded no event
        usage = codex_usage(codex_turns, partial=harness == "codex-openai")
        if usage:
            rec["codex_usage"] = usage
        if codex_turns and (usage is None or usage["turns"] < len(codex_turns)):
            rec["codex_usage_unparsed"] = True  # at least one completed turn lacked usable counts
        if len(heartbeat_ts) >= 2:
            heartbeat_ts.sort()
            max_gap = max(heartbeat_ts[i+1] - heartbeat_ts[i] for i in range(len(heartbeat_ts)-1))
            rec["heartbeat_max_interval_s"] = max_gap
        elif len(heartbeat_ts) == 1:
            rec["heartbeat_max_interval_s"] = 0
        if timed_out or stalls > 0 or stream_truncated:
            rec["stream_data_complete"] = False
        if harness == "codex-openai":
            estimate = codex_cost_estimate(usage)
            if (estimate is None or rec.get("stream_data_complete") is False or stream_parse_errors
                    or rec.get("stream_drain_error") or rec["harness_exit_code"] != 0
                    or cost_doubt or rec.get("codex_usage_unparsed")
                    or turns_started > usage["turns"]):
                rec["metrics_missing"] = True
            else:
                rec["cost_estimated_usd"] = estimate
        if meta and meta.get("metrics"):
            rec.update(extract_metrics(meta["metrics"], metric_events, secrets))
            rec.update(harness_outcome(meta["metrics"], metric_events, secrets))
            if cost_doubt:
                rec["metrics_partial"] = True
            if harness == "chela-codex" and cost_unpriced_expected(dict(rec)):
                # chela has no price for the id: tokens are real, cost is unpriced, not missing
                rec["cost_unpriced_expected"] = True
                if "cost_usd" in rec:
                    del rec["cost_usd"]
        exempt = arm_prefixes(harness)

        def _is_exempt(f, post):
            if not is_scope_exempt(f, exempt):
                return False
            # an empty arm state dir is recorded as `dir:empty` under its bare name, with no
            # trailing slash; a regular file of that name is not a directory marker and stays a
            # violation
            if is_bare_state_dir(f, exempt):
                return "dir:empty" in (pre_hashes.get(f), post.get(f))
            return True

        def _clear_infra():
            # a scope violation or an unreadable path is a counted fail: it must not be hidden
            # behind an infra signature that would exclude the run (F2)
            if "infra_signature" in rec:
                del rec["infra_signature"]
            if str(rec.get("error", "")).startswith("infra_error:"):
                del rec["error"]
        allowed = task.get("allowed_edits")
        post = None
        if allowed is not None and harness == "dummy":
            # dummy harness writes its own marker file; exempt it (dummy-only)
            allowed = list(allowed) + ["harness-output.txt"]
        if allowed is not None:
            post = tree_hashes(workdir)
            # a file the run left unreadable cannot be scope-checked; it fails the run rather
            # than raising, so a run cannot get itself excluded as an infra error (#774)
            unread = sorted(f for f, v in post.items()
                            if v.startswith("unreadable:") and pre_hashes.get(f) != v)
            if unread:
                _clear_infra()
                rec["verify"], rec["passed"] = f"UNREADABLE_AFTER_RUN: {unread[:5]}", False
                return rec
            # a path unreadable before AND after compares equal, so it is never "changed": it
            # is recorded (a sample and the total) and the report weakens the run (#1061)
            both = sorted(f for f, v in post.items()
                          if v.startswith("unreadable:") and pre_hashes.get(f) == v)
            if both:
                rec["scope_unreadable"] = both[:5]
                rec["scope_unreadable_count"] = len(both)
            changed = _changed_entries(pre_hashes, post, lambda p: is_scope_exempt(p, exempt))
            # harness-internal state dirs (e.g. .thclaws/) are not task edits —
            # but NEVER silently: exempted changes are recorded in the JSONL so
            # anomalies under these prefixes stay visible (review PR#13 issue 1)
            exempted = sorted(f for f in changed if _is_exempt(f, post))
            if exempted:
                # the list is a 20-entry sample; the count keeps the total visible
                # (chela's .sandbox-home/ npm cache alone often holds more than 20)
                rec["scope_exempt_changes"] = exempted[:EXEMPT_SAMPLE_MAX]
                rec["scope_exempt_count"] = len(exempted)
                # per-category totals, so a set the sample truncates is still accounted for (B26)
                rec["scope_exempt_summary"] = summarize_exempt(exempted, exempt)
            changed = {f for f in changed if not _is_exempt(f, post)}
            violations = changed - set(allowed)
            for f in changed & set(allowed):
                if (workdir / f).is_symlink():
                    violations.add(f + " (became symlink)")
            if violations:
                _clear_infra()
                rec["verify"] = f"SCOPE_VIOLATION: {sorted(violations)[:5]}"
                rec["passed"] = False
                return rec
        if post is None:
            post = tree_hashes(workdir)  # before the exempt dirs are removed and verify runs
        # The exempt dirs are never inspected, so a planted file there could satisfy a recursive
        # verify (grep -r). The scope check above has already recorded them (for a task with
        # allowed_edits); delete them before verify, whatever the task (chela#779).
        removed = []
        for pfx in arm_prefixes(harness):
            d = workdir / pfx.rstrip("/")
            if not os.path.lexists(d):
                continue
            try:
                if d.is_dir() and not d.is_symlink():
                    shutil.rmtree(d, ignore_errors=True)
                else:
                    d.unlink()
            except OSError:
                pass  # checked just below: still present fails the run
            removed.append(pfx)
            if os.path.lexists(d):
                rec["verify"], rec["passed"] = f"EXEMPT_DIR_NOT_REMOVED: {pfx}", False
                return rec
        if removed:
            rec["scope_exempt_removed"] = removed
        # An escaped child (setsid) is out of reach of killpg; compare the tree with the scope-check hash once
        # more right before verify starts. Writes after this point are not seen (bwrap's pid namespace ends
        # them for a sandboxed run).
        late_paths, late_n = tree_changed_after_hash(
            post, tree_hashes(workdir), lambda p: is_scope_exempt(p, arm_prefixes(harness)))
        if late_n:
            rec["tree_changed_after_hash"], rec["tree_changed_after_hash_count"] = late_paths, late_n
        vs = task.get("verify_script")
        if task.get("verify_ast"):
            # the AST verifier runs in the same offline sandbox as a verify_script, with the bench
            # tree (verifier code and wheels) bound read-only; exit 0 accept, 1 reject, 2 no verdict
            bench_root = AST_CLI.resolve().parent.parent
            vcmd = [sys.executable, "-I", str(AST_CLI), task["verify_ast"]]
            _sb = sandbox_available() and harness != "dummy"
            if _sb:
                vcmd = sandbox_cmd(vcmd, workdir, net=False, extra_ro=[bench_root] + ([] if sys.prefix.startswith("/usr") else [sys.prefix]))
            try:
                v = subprocess.run(vcmd, cwd=workdir, env=verify_env(workdir),
                                   capture_output=True, timeout=300)
                rec["verify"], rec["passed"], detail = _verdict(v, secrets, timed_out, stalls, sandboxed=_sb)
                if detail:
                    rec["verify_detail"] = detail
            except subprocess.TimeoutExpired:
                rec["verify"] = "VERIFY_TIMEOUT"; rec["passed"] = False
        elif vs:
            bench_root = Path(__file__).resolve().parent
            script = (bench_root / vs).resolve()
            if not script.is_relative_to(bench_root) or "fixtures" in script.parts:
                raise ValueError(f"verify_script outside bench root or in fixtures: {vs}")
            # private copy — never exposed inside workdir, immune to workdir tampering
            with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as tf:
                tf.write(script.read_text()); private = tf.name
            try:
                # -I: the wrapper runs in the task workdir; no cwd or user site on sys.path
                vcmd = ["python3", "-I", "-c", SCRIPT_WRAPPER, private]
                _sb = sandbox_available()
                if _sb:
                    vcmd = sandbox_cmd(vcmd, workdir, net=False, extra_ro=[private])
                v = subprocess.run(vcmd, cwd=workdir,
                                   env=verify_env(workdir), capture_output=True, timeout=300)
                rec["verify"], rec["passed"], detail = _verdict(v, secrets, timed_out, stalls, sandboxed=_sb)
                if detail:
                    rec["verify_detail"] = detail
            except subprocess.TimeoutExpired:
                rec["verify"] = "VERIFY_TIMEOUT"; rec["passed"] = False
            finally:
                os.unlink(private)
        elif not (vtok := shlex.split(task["verify_cmd"])) or os.sep in vtok[0] \
                or vtok[0] not in VERIFY_ALLOWLIST:
            rec["verify"] = "REJECTED_CMD"; rec["passed"] = False
        else:
            try:
                if sandbox_available() and harness != "dummy":
                    vtok = sandbox_cmd(vtok, workdir, net=False)
                v = subprocess.run(vtok, cwd=workdir, env=verify_env(workdir),
                                   capture_output=True, timeout=300)
                rec["verify"] = "exit0" if v.returncode == 0 else f"exit{v.returncode}"
                rec["passed"] = (v.returncode == 0) and not timed_out and stalls == 0
            except subprocess.TimeoutExpired:
                rec["verify"] = "VERIFY_TIMEOUT"; rec["passed"] = False
        if usage_candidate and rec.get("verify") != "exit0":
            # nothing but the arm's own by-products may have changed, and verify must not pass:
            # otherwise the run did work and counts (F2). A task with no allowed_edits has no scope
            # check above, so the tree was read just before.
            did_work = {f for f in _changed_entries(pre_hashes, post) if not _is_exempt(f, post)}
            if not did_work and not rec.get("edit_diff") and not rec.get("edit_diff_withheld"):
                rec["infra_signature"], rec["error"] = "harness_usage", "infra_error:harness_usage"
        if rec.get("infra_signature") in INFRA_STOP_AFTER:
            rec["passed"] = False  # whatever verify said: the run is infrastructure, not a result
        if removed and (rec.get("verify") != "exit0"
                        or removed_unproven(rec.get("scope_exempt_summary"), removed, rec.get("scope_exempt_count"),
                                            rec.get("scope_exempt_changes"), scope_checked=allowed is not None)):
            # the verify may have needed what was deleted: say so, not just "exit1" (#779). A pass is
            # recorded too when the summary and the sample do not show everything the removed dirs held:
            # the record must not read as if the deleted state had been fully seen (B41, chela#1112)
            rec["scope_exempt_removed_before_verify"] = {"dirs": removed,
                                                         "verify": rec.get("verify")}
    except BaseException as e:
        # main() keeps what was measured (cost, tokens, exit code) in the infra_error record
        e.bench_partial_rec = dict(rec)
        raise
    finally:
        try:
            if proc is not None and not group_reaped:
                _kill_group(proc.pid)
                proc.wait()
                reap_group(proc.pid)
            _rmtree_unlocked(workdir)  # disposable, always cleaned
            if staged:  # the stage never outlives the run; the real login is rewritten only if valid
                rec["auth_writeback"] = finish_auth(harness, *staged, secrets=ctx.get("secrets"))
        except BaseException as e:
            e.bench_partial_rec = dict(rec)  # a failed cleanup must not hide a paid run from the cap
            raise
    return rec

REDACTED = "<redacted>"
WITHHELD = "<withheld: secret>"
EXIT_CAMPAIGN_INCOMPLETE = 5  # rows and trailer written, but an arm has no counted run or the plan was cut short
SECRET_MIN = 8  # a shorter env_pass value refuses the campaign
# Text caps, applied after redaction so a cut never leaves part of a value behind (#776).
HEAD_CAPS = {"edit_diff": 20000, "error": 500}
TAIL_CAPS = {"traceback": 4000}
EDGE_MIN = 6  # a value clipped elsewhere leaves a prefix or suffix at least this long
# The env_pass values of this campaign, set once by main(). Every console line, exit message and
# record goes through scrub() with them; helpers take an explicit secrets= to override (#776).
SECRETS = {}

def _live(secrets):
    return {n: v for n, v in (SECRETS if secrets is None else secrets).items() if v}

def _squash(s):
    # whitespace and invisible/bidi characters: a value split by either is still that value (B32)
    return INFO_STRIP_RE.sub("", re.sub(r"\s+", "", s))

def _redact_text(s, secrets, hits=None, edges=True):
    """Every env_pass value in s replaced, longest first, so a value inside another cannot leave
    a remainder. A string that ends with the start of a value, or starts with its end, was
    clipped through it (by a serializer cap): that part goes too."""
    hits = set() if hits is None else hits
    for name, val in sorted(secrets.items(), key=lambda kv: -len(kv[1])):
        if val in s:
            s = s.replace(val, REDACTED)
            hits.add(name)
        if not edges:
            continue
        for k in range(len(val) - 1, EDGE_MIN - 1, -1):
            if s.endswith(val[:k]):
                s = s[:-k] + REDACTED
                hits.add(name)
                break
        for k in range(len(val) - 1, EDGE_MIN - 1, -1):
            if s.startswith(val[-k:]):
                s = REDACTED + s[k:]
                hits.add(name)
                break
    return s

FRAG_MIN = 4  # fragments this long or longer that together cover a value expose it

def _covered(val, blob):
    """True when substrings of val, each at least FRAG_MIN long and each found somewhere in blob,
    together cover every character of val: fragments in any order, in any field (#776)."""
    n = len(val)
    if n < FRAG_MIN:
        return False
    covered = [False] * n
    for i in range(n - FRAG_MIN + 1):
        j = i + FRAG_MIN
        if val[i:j] not in blob:
            continue
        while j < n and val[i:j + 1] in blob:
            j += 1
        covered[i:j] = [True] * (j - i)
    return all(covered)

def _exposes(squashed_text, secrets):
    """A whitespace-stripped text that holds a value whole, or fragments covering it."""
    return any(sv and (sv in squashed_text or _covered(sv, squashed_text))
               for sv in map(_squash, secrets.values()))

def scrub(text, secrets=None, hits=None, edges=True):
    """The one choke point for any text that leaves the driver: values redacted on the full text,
    then, if one is still there once whitespace is removed (split over lines), the whole text is
    withheld (fail closed)."""
    secrets = _live(secrets)
    hits = set() if hits is None else hits
    s = _redact_text(str(text), secrets, hits, edges)
    if JWT_RE.search(s):  # a JWT-shaped string is a credential whoever wrote it (B23)
        return WITHHELD
    squashed = _squash(s)
    for name, val in secrets.items():
        if _exposes(squashed, {name: val}):
            hits.add(name)
            return WITHHELD
    return s

CLIP_CAP_INVALID = "<clip-cap-invalid>"  # a computed cap that is not an int: visible, nothing leaked


def redact_then_clip(text, cap, secrets=None, tail=False):
    """Clip only text that is already scrubbed: a cut can never leave a fragment of a value."""
    s = scrub(text, secrets)
    # a cap of 0 or less keeps nothing (s[-0:] is the whole string); so does one that is not a real
    # int (a computed cap that came out a bool, float, nan or None): fail closed, never raise (#1070)
    if not isinstance(cap, int) or isinstance(cap, bool) or cap <= 0:
        return "" if isinstance(cap, int) and not isinstance(cap, bool) else CLIP_CAP_INVALID
    if len(s) <= cap:
        return s
    if not tail:
        kept = s[:cap]
        for mk in (REDACTED, WITHHELD):  # a marker the cut lands inside: drop its head, whole or none
            for k in range(1, len(mk)):
                if kept.endswith(mk[:k]) and s.startswith(mk[k:], cap):
                    return kept[:-k]
        return kept
    kept, i = s[-cap:], len(s) - cap
    for mk in (REDACTED, WITHHELD):
        for k in range(1, len(mk)):
            if s[:i].endswith(mk[:k]) and kept.startswith(mk[k:]):
                return kept[len(mk) - k:]
    return kept

def _say(msg, file=None):
    print(scrub(msg), file=file or sys.stdout)

def _die(msg):
    sys.exit(scrub(msg))

def _redact(v, secrets, hits):
    if isinstance(v, str):
        return scrub(v, secrets, hits)
    if isinstance(v, dict):  # nested keys are harness text (event kinds): contiguous values only
        return {(scrub(k, secrets, hits, edges=False) if isinstance(k, str) else k):
                _redact(x, secrets, hits) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_redact(x, secrets, hits) for x in v]
    return v

def _redact_body(body, secrets, hits):
    # the record's own keys are the driver's schema, never rewritten (a value like
    # "task_id-synthetic" must not rename task_id); a key that holds a value fails closed below
    return {k: _redact(x, secrets, hits) for k, x in body.items()}

def _strings(v):
    if isinstance(v, str):
        yield v
    elif isinstance(v, dict):
        for k, x in v.items():
            yield from _strings(k)
            yield from _strings(x)
    elif isinstance(v, list):
        for x in v:
            yield from _strings(x)

def _leaks(line, secrets):
    if any(v in line or json.dumps(v)[1:-1] in line for v in secrets.values()):
        return True
    # a value split over lines or adjacent fields, or covered by fragments anywhere in the record
    # (a version line ending in its start, the model field holding the rest)
    texts = [_squash(t) for t in _strings(json.loads(line))]
    return _exposes("".join(texts), secrets) or _exposes("\x00".join(texts), secrets)

def serialize_record(rec, secrets=None):
    """One JSONL line. Redaction is the last step: every field, the metadata added here
    included, is redacted, then capped; redacted_env names the vars, never a value. A text field
    that still holds a value once whitespace is removed is withheld and named in withheld_fields.
    A field that cannot be serialized is dropped and named; the rest, passed included, is kept
    (#774). A line that still holds a value is replaced by a bare error record (fail closed)."""
    secrets = _live(secrets or {})
    try:
        json.dumps(rec, allow_nan=False)
        body = dict(rec)
    except (ValueError, TypeError) as e:
        body, dropped = {}, []
        for k, v in rec.items():
            try:
                json.dumps(v, allow_nan=False)
                body[k] = v
            except (ValueError, TypeError):
                dropped.append(str(k))
        body.update(unserializable_keys=dropped, unserializable_error=type(e).__name__,
                    metrics_missing=True)
    hits = set()
    body = _redact_body(body, secrets, hits)
    withheld = sorted(k for k, x in body.items() if x == WITHHELD and rec.get(k) != WITHHELD)
    if hits:
        body["redacted_env"] = sorted(hits)
    if withheld:
        body["withheld_fields"] = withheld
    for k, n in HEAD_CAPS.items():
        if isinstance(body.get(k), str):
            body[k] = redact_then_clip(body[k], n, secrets)
    for k, n in TAIL_CAPS.items():
        if isinstance(body.get(k), str):
            body[k] = redact_then_clip(body[k], n, secrets, tail=True)
    body = _redact_body(body, secrets, set())  # e.g. a var whose value is its own name
    line = json.dumps(body, allow_nan=False)
    if not _leaks(line, secrets):
        return line
    ident = {k: body[k] for k in ("task_id", "harness", "rep") if k in body}
    # the lifecycle markers say whether the harness started, so report.py counts a late failure
    # as a fail instead of excluding it; only their non-secret shapes are kept
    ident.update({k: body[k] for k in ("harness_exit_code", "harness_reported_exit_code")
                  if isinstance(body.get(k), int) and not isinstance(body[k], bool)})
    if body.get("harness_started") is True:
        ident["harness_started"] = True
    for fallback in ({**ident, "error": "redaction_failed", "passed": False},
                     {"error": "redaction_failed", "passed": False}):
        line = json.dumps(fallback)
        if not _leaks(line, secrets):
            return line
    raise RuntimeError("redaction failed: no record could be written without an env_pass value")

class _Parser(argparse.ArgumentParser):
    """argparse whose usage, help and error output go through scrub()."""
    def __init__(self, *args, secrets=None, **kw):
        self._secrets = secrets or {}
        super().__init__(*args, **kw)

    def _print_message(self, message, file=None):
        if message:
            super()._print_message(scrub(message, self._secrets), file)

    def exit(self, status=0, message=None):
        super().exit(status, scrub(message, self._secrets) if message else message)

def main():
    # The command line can carry a value too (an unknown argument is echoed): argparse's own
    # messages are scrubbed with the values of every arm, read before parsing (#776).
    global SECRETS
    every = {n: os.environ[n] for m in ARM_META.values() for n in m.get("env_pass", [])
             if os.environ.get(n)}
    if alias := os.environ.get(CODEX_KEY) or every.get(OPENAI_KEY):
        every[CODEX_KEY] = alias
    SECRETS = every
    ap = _Parser(secrets=every)
    ap.add_argument("--tasks", required=True, help="task YAML file or directory")
    ap.add_argument("--max-runs", type=int, required=True,
                    help="hard cap; must cover tasks x harnesses x reps or nothing runs")
    ap.add_argument("--harness", required=True,
                    help="comma-separated arms: " + ",".join(sorted(HARNESSES)))
    ap.add_argument("--reps", type=int, default=1)
    ap.add_argument("--max-cost-usd", type=float, help="between-run spend cap (required for OpenAI API-key arms)")
    ap.add_argument("--run-reserve-usd", type=float, default=0.60,
                    help="minimum headroom for the next run (default $0.60)")
    ap.add_argument("--chela-bin", help="pinned chela build (required for "
                    + ",".join(sorted(PINNED_CHELA_ARMS)) + ")")
    ap.add_argument("--turn-cap", type=int, default=80)
    ap.add_argument("--load-max", type=float, default=6.0)
    ap.add_argument("--load-wait-max", type=float, default=1800)
    ap.add_argument("--nice", type=int, default=10)
    ap.add_argument("--out", default="results.jsonl")
    ap.add_argument("--no-sandbox", action="store_true",
                    help="operator-only escape hatch; NEVER read from task files")
    ap.add_argument("--fixture-root", default="bench/fixtures")
    a = ap.parse_args()
    harnesses = [h for h in a.harness.split(",") if h]
    # env_pass values are redacted from every record, console line and exit message: a hostile
    # run could write one into a watched file (edit_diff), the stream or an exception message.
    # So they are known before anything is printed (#776).
    unknown = [h for h in harnesses if h not in HARNESSES]
    if not harnesses or unknown or len(set(harnesses)) != len(harnesses):
        _die(f"--harness: unknown or repeated arm in {scrub(a.harness)!r}")
    selected = set(harnesses)
    SECRETS = {n: every[n] for h in harnesses for n in ARM_META.get(h, {}).get("env_pass", []) if n in every}
    if OPENAI_KEY in SECRETS and "codex-openai" in selected:
        SECRETS[CODEX_KEY] = SECRETS[OPENAI_KEY]  # the child copy, never the operator's override
    if CODEX_KEY in every and selected & OPENAI_ARMS and every[CODEX_KEY] != SECRETS.get(CODEX_KEY):
        SECRETS["host:" + CODEX_KEY] = every[CODEX_KEY]
    # A short value cannot be redacted without false hits, and one that is also text of this
    # driver (a key like "attempted") cannot be told apart from its own output: both are refused
    # (fail closed), naming the var only. An unset one is env_missing per run.
    short = sorted(n for n, v in SECRETS.items() if len(v) < SECRET_MIN)
    if short:
        _die(f"refused: env_pass {', '.join(short)} is under {SECRET_MIN} characters, too short "
             "to redact reliably")
    own = Path(__file__).read_text(errors="replace")
    clash = sorted(n for n, v in SECRETS.items() if v in own)
    if clash:
        _die(f"refused: env_pass {', '.join(clash)} is text that run.py itself writes, so it "
             "could not be redacted from the records")
    if selected & OPENAI_ARMS:
        if selected & (PAIRED_ARMS | FAIR_ARMS):
            _die("run the OpenAI API-key arms separately from the OAuth pair and fair arms")
        if a.max_cost_usd is None:
            _die("--max-cost-usd is required for the OpenAI API-key arms")
    for flag, amount in (("--max-cost-usd", a.max_cost_usd), ("--run-reserve-usd", a.run_reserve_usd)):
        if amount is not None and (not math.isfinite(amount) or amount <= 0):
            _die(f"{flag} must be finite and > 0")
    budget = Decimal(str(a.max_cost_usd)) if a.max_cost_usd is not None else None
    reserve, spent, unknown_cost, stopped = Decimal(str(a.run_reserve_usd)), Decimal(0), False, None
    floor = reserve  # the least that a run of an OpenAI arm is charged
    # plain codex is refused --no-sandbox too, as defense in depth: its sandbox is codex's own,
    # nested in bwrap (B25)
    sandbox_required = sorted((FAIR_ARMS | PAIRED_ARMS | OPENAI_ARMS | {"codex"}) & selected)
    if a.no_sandbox and sandbox_required:
        _die(f"--no-sandbox is refused for {','.join(sandbox_required)}: the fair and paired arms must "
             "share the sandbox, and an arm that turns its own sandbox off needs bwrap")
    global NO_SANDBOX
    NO_SANDBOX = a.no_sandbox
    if a.reps < 1 or a.turn_cap < 1:
        _die("--reps and --turn-cap must be >= 1")
    chela_bin = None
    if PINNED_CHELA_ARMS & set(harnesses):
        if not a.chela_bin:
            _die("--chela-bin is required for " + ",".join(sorted(PINNED_CHELA_ARMS & selected))
                 + " (a pinned build)")
        chela_bin = os.path.realpath(os.path.expanduser(a.chela_bin))
        if chela_bin == os.path.realpath(os.path.expanduser("~/ops/bin/chela")):
            _die("--chela-bin must be a pinned build, not ~/ops/bin/chela (deploys move it)")
        if not (os.path.isfile(chela_bin) and os.access(chela_bin, os.X_OK)):
            _die(f"--chela-bin {chela_bin}: not an executable file")
    tp = Path(a.tasks)
    paths = sorted(tp.rglob("*.yaml")) if tp.is_dir() else [tp]
    tasks = [load_task(p) for p in paths]
    if not tasks:
        _die(f"--tasks {a.tasks}: no task YAML found, nothing to run")
    seen = {}
    for p, t in zip(paths, tasks):
        if t["id"] in seen:  # their records would collide and report.py would refuse them
            _die(f"task id {t['id']!r} is used by both {seen[t['id']]} and {p}")
        seen[t["id"]] = p
        bad = fixture_exempt_paths(t, a.fixture_root)
        if bad:
            _die(f"task {p}: fixture ships {bad[:5]} under a scope-exempt prefix; the scope "
                     "check would never see edits there (chela#779)")
    plan = plan_runs(tasks, harnesses, a.reps)
    if len(plan) > a.max_runs:
        _die(f"ABORT: campaign needs {len(plan)} runs ({len(tasks)} tasks x "
                 f"{len(harnesses)} arms x {a.reps} reps) but --max-runs is {a.max_runs}")
    # Arm-fatal conditions are checked once here, not discovered again for every task.
    if not NO_SANDBOX and any(h != "dummy" for h in harnesses) and not sandbox_available():
        _die("bwrap not available: real harnesses require the OS sandbox (issue #3)")
    identity = {}
    for h in harnesses:
        if h in ARM_META or h in PAIRED_ARMS:
            binary = HARNESSES[h]("", {"cap": a.turn_cap, "chela_bin": chela_bin})[0]
            identity[h] = harness_identity(binary)
            err = identity[h].get("harness_version_error")
            if err and h in FAIR_ARMS:
                _die(f"{h}: harness identity probe failed ({err}); a fair arm needs its "
                         "binary identity recorded")
            if err:
                _say(f"WARNING: {h}: harness identity probe failed ({err}); every {h} record "
                     "carries harness_version_error", file=sys.stderr)
        elif h != "dummy":
            _say(f"WARNING: {h}: no harness identity is probed for this arm; its records carry "
                 "no harness_sha256 or version", file=sys.stderr)
    for h in sorted(PAIRED_ARMS & set(harnesses)):  # before any run is spent (B23)
        bad = paired_preflight(h, identity.get(h))
        if bad:
            _die("refused: " + "; ".join(bad))
        add_auth_secrets(h, real_auth_file(h))  # redacted from every record from the start
    infra_streak, auth_stopped = {}, set()  # harness -> (signature, consecutive count)
    counts = {"attempted": 0, "counted": 0, "skipped": 0, "errored": 0}
    counted_by, at = dict.fromkeys(harnesses, 0), None
    with open(a.out, "a") as out:
        try:
            for rep, task, harness in plan:
                if harness in auth_stopped:
                    continue
                if budget is not None and spent + reserve > budget:
                    stopped = "cost_cap"
                    break
                at = f"{task['id']}/{harness}/r{rep}"  # named in the trailer if this run aborts the campaign
                ok, load = wait_for_load(a.load_max, a.load_wait_max, log=_say)
                ctx = {"cap": a.turn_cap, "chela_bin": chela_bin, "nice": a.nice, "rep": rep,
                       "load1": round(load, 2), "identity": identity.get(harness),
                       "secrets": SECRETS}
                if not ok:
                    rec = {"task_id": task["id"], "harness": harness, "rep": rep, "skipped": "load",
                           "load1_at_start": ctx["load1"], "passed": False}
                else:
                    try:
                        rec = run_one(task, harness, Path(a.fixture_root), ctx)
                    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as e:
                        # Infra failures of one run; anything else is a driver bug and stops the
                        # campaign (the trailer below still records how far it got).
                        tb = traceback.format_exc()
                        _say(tb, file=sys.stderr)
                        # what the run measured before failing (cost, tokens) is kept (#774)
                        rec = {**getattr(e, "bench_partial_rec", {}),
                               "task_id": task["id"], "harness": harness, "rep": rep,
                               "error": f"infra_error:{type(e).__name__}: {e}",
                               "traceback": tb, "load1_at_start": ctx["load1"],
                               "passed": False}
                if budget is not None and (rec.get("harness_started") is True or "harness_exit_code" in rec):
                    cost, complete_cost = run_cost(rec)
                    cost = Decimal(str(cost or 0))
                    if not complete_cost:
                        charge = max(reserve, cost)
                        spent += charge
                        rec["cost_reserve_charged_usd"] = float(charge)
                        unknown_cost = True
                    else:
                        # a call that the harness did not report must still fit under the cap
                        spent += max(cost, floor) if harness in OPENAI_ARMS else cost
                        reserve = max(reserve, cost)
                line = serialize_record(rec, SECRETS)
                out.write(line + "\n")
                out.flush()
                rec = json.loads(line)  # the console line shows only the redacted record
                if harness in USAGE_ARMS:
                    sig = rec.get("infra_signature")
                    # consecutive records with the same infra signature; the limits are
                    # INFRA_STOP_AFTER, the one place they are written
                    last_sig, last_n = infra_streak.get(harness, (None, 0))
                    n = last_n + 1 if sig in INFRA_STOP_AFTER and sig == last_sig else 1
                    infra_streak[harness] = (sig, n) if sig in INFRA_STOP_AFTER else (None, 0)
                    if sig in INFRA_STOP_AFTER and n >= INFRA_STOP_AFTER[sig] \
                            and harness not in auth_stopped:
                        auth_stopped.add(harness)
                        why = ("its CLI rejected the command line (usage error); check the "
                               "installed CLI version against the argv in HARNESSES"
                               if sig == "harness_usage" else
                               (f"{n} auth failures in a row; check the supplied API key" if harness in OPENAI_ARMS
                                else f"{n} auth failures in a row; log in again and re-run it"))
                        _say(f"STOPPING {harness}: {why}", file=sys.stderr)
                counts["attempted"] += 1
                kind = "skipped" if rec.get("skipped") else "errored" if rec.get("error") else "counted"
                counts[kind] += 1
                if kind == "counted":
                    counted_by[harness] += 1
                cost_text = rec.get("cost_usd", "-")
                if "cost_estimated_usd" in rec:
                    cost_text = f"{rec['cost_estimated_usd']} (estimate)"
                if "cost_reserve_charged_usd" in rec:
                    cost_text = f"{rec['cost_reserve_charged_usd']} (reserve; unknown cost)"
                _say(f"r{rep} {rec.get('task_id')} {harness}: passed={rec.get('passed')} "
                      f"wall={rec.get('wall_secs', '-')}s cost={cost_text} "
                      f"skipped={rec.get('skipped', '')} error={rec.get('error', '')}")
                at = None  # cleared last: a failure in anything above still names this run
                # the real cost may be above the charge, so no run may start after such a run
                if unknown_cost and counts["attempted"] < len(plan):
                    stopped = "unknown_cost"
                    break
        finally:  # an interrupted campaign is told apart from a complete one by this line
            exc = sys.exc_info()[1]
            trailer = {"campaign_end": True, "planned": len(plan), **counts,
                       "complete": counts["attempted"] == len(plan)}
            if budget is not None:
                partial = getattr(exc, "bench_partial_rec", {})
                if at and partial.get("harness_started") is True:
                    charge = reserve
                    if isinstance(exc, KeyboardInterrupt):
                        cost, _ = run_cost(partial)
                        charge = max(reserve, Decimal(str(cost or 0)))
                    spent += charge  # run_one raised before the run could be charged
                trailer["spent_usd"] = float(spent)
                if stopped:
                    trailer["stopped"] = stopped
            if at and exc is not None and not trailer["complete"]:  # which run aborted it; the class only
                trailer.update(aborted_at=at, error=type(exc).__name__)
            out.write(serialize_record(trailer, SECRETS) + "\n")
    _say(f"runs: planned {len(plan)}, attempted {counts['attempted']}, counted {counts['counted']}, "
          f"skipped {counts['skipped']}, errored {counts['errored']}")
    if stopped:
        _say(f"run: campaign incomplete: {stopped}, charged ${spent} after {counts['attempted']} run(s)",
             file=sys.stderr)
        sys.exit(EXIT_CAMPAIGN_INCOMPLETE)
    if budget is not None and trailer["complete"]:
        warnings = (["cost_cap (spend exceeded the cap)"] if spent > budget else []) + (
            ["unknown_cost (the charge may be too low)"] if unknown_cost else [])
        if warnings:
            _say(f"WARNING: final run: {'; '.join(warnings)}, charged ${spent}", file=sys.stderr)
    if counts["counted"] == 0:
        _die("no run was counted (every run was skipped or errored)")
    none = [h for h, n in counted_by.items() if n == 0]
    if none or not trailer["complete"]:
        # one arm with no measurement is no comparison, and a stopped arm leaves the campaign short, even
        # when other arms counted (#1061 S4): rows and trailer are written, the exit says so (5)
        why = ([f"no run was counted for {', '.join(none)}"] if none else []) + (
            [f"only {counts['attempted']} of {len(plan)} planned runs were attempted"]
            if not trailer["complete"] else [])
        _say(scrub("run: campaign incomplete: " + "; ".join(why)), file=sys.stderr)
        sys.exit(EXIT_CAMPAIGN_INCOMPLETE)

def cli():
    """main() with a last guard: an unexpected exception's message and traceback can carry an
    env_pass value, so they are printed scrubbed and the process exits non-zero (#776)."""
    try:
        main()
    except SystemExit as e:
        if isinstance(e.code, str):
            sys.exit(scrub(e.code))
        raise
    except BaseException as e:  # noqa: BLE001 -- every exit path is scrubbed
        _say(traceback.format_exc(), file=sys.stderr)
        sys.exit(130 if isinstance(e, KeyboardInterrupt) else 1)

if __name__ == "__main__":
    cli()
