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
import re, stat, traceback
from pathlib import Path

from fixture_version import FIXTURE_DIGEST_VERSION
from scope_exempt import ALL_EXEMPT_PREFIXES, arm_prefixes, is_scope_exempt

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
HARNESSES = {
    "claude-code":     _cc("claude-sonnet-5-5"),
    "chela-native":    _chela("claude-sonnet-5-5"),
    "chela-glm":       _chela("glm-5.3"),
    "claude-code-glm": _cc("glm-5.3"),
    # The pre-#766 "chela" arm: chela driving Claude Code through the agent-sdk subprocess
    # provider. 2026-08-08 measured this, so it is NOT a chela-native baseline.
    "chela-agent-sdk": _chela("agent/claude-sonnet-5", CHELA_AGENT_SDK_BIN),
    "codex":   lambda p, c: ["codex", "exec", "--full-auto", "--skip-git-repo-check", p],
    "thclaws": lambda p, c: ["thclaws", "-p", p, "-m", "agent/claude-sonnet-5"],
    "dummy":   lambda p, c: ["sh", "-c", "echo dummy-harness-ran > harness-output.txt"],
}
# metrics: which stream parser reads the record's tokens/cost ("cc" = Claude Code `result`,
# "chela" = chela `process_end`). env_pass: env var NAMES copied from the operator's
# environment; a missing one fails the run closed. Values never enter argv, records or logs.
ARM_META = {
    "claude-code":     {"model": "claude-sonnet-5-5", "metrics": "cc", "env_pass": ["ANTHROPIC_API_KEY"]},
    "chela-native":    {"model": "claude-sonnet-5-5", "metrics": "chela", "env_pass": ["ANTHROPIC_API_KEY"]},
    "chela-glm":       {"model": "glm-5.3", "metrics": "chela", "env_pass": ["GLM_API_KEY", "GLM_BASE_URL"]},
    "claude-code-glm": {"model": "glm-5.3", "metrics": "cc",
                        "env_pass": ["ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN"]},
    "chela-agent-sdk": {"model": "agent/claude-sonnet-5", "metrics": "chela", "env_pass": [],
                        "baseline": False},
}
PINNED_CHELA_ARMS = {"chela-native", "chela-glm"}
# The arms the fair-arms invariant covers: same prompt, fixture, sandbox, timeout, cap.
FAIR_ARMS = {"claude-code", "chela-native", "chela-glm", "claude-code-glm"}
VERIFY_ALLOWLIST = {"cargo", "npm", "pnpm", "npx", "pytest", "python3", "vitest", "grep", "test", "diff"}

SAFE_ENV = {"PATH", "LANG", "LC_ALL", "TERM", "TZ", "USER", "SHELL"}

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

def load_task(path: Path) -> dict:
    t = yaml.safe_load(path.read_text())
    for req in ("id", "prompt"):
        if req not in t:
            _die(f"task {path}: missing required field '{req}'")
    if "verify_cmd" not in t and "verify_script" not in t:
        _die(f"task {path}: needs verify_cmd or verify_script")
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

def sandbox_cmd(inner, workdir, net, extra_ro=(), auth=False, harness=None, chela_bin=None):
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
    for pth in extra_ro:
        cmd += ["--ro-bind", str(pth), str(pth)]
    cmd += ["--bind", str(workdir), str(workdir), "--chdir", str(workdir)]
    return cmd + list(inner)

def sandbox_available():
    return shutil.which("bwrap") is not None

NO_SANDBOX = False
METRIC_EVENTS = {"result", "system", "process_start", "process_end", "subagent_end", "error"}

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
                          chela_bin=ctx.get("chela_bin"))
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
    sub_costs, sub_missing = [], 0
    for ev in events:
        t = ev.get("type")
        if t == "subagent_end":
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
        # Calls with no usage block or no price make the totals an undercount.
        if m.get("usage_missing_calls") or m.get("unpriced_calls"):
            m["metrics_partial"] = True
            m["metrics_missing"] = True
    if "tokens" not in m or "cost_usd" not in m or "api_calls" not in m:
        m["metrics_missing"] = True
    return m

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
            if not stat.S_ISREG(st.st_mode):
                continue
            h = hashlib.sha256()
            try:  # an unreadable file is an entry, not an exception: the agent may have made it
                size = st.st_size
                with p.open("rb") as fh:
                    if size > TREE_HASH_MAX:
                        h.update(fh.read(65536))
                        h.update(str(size).encode())
                    else:
                        for chunk in iter(lambda: fh.read(65536), b""):
                            h.update(chunk)
            except OSError as e:
                entries[rel] = f"unreadable:{type(e).__name__}"
                continue
            entries[rel] = h.hexdigest()
    return entries

def _changed_entries(pre: dict, post: dict) -> set:
    """Entries whose hash differs between two tree_hashes. A `dir:empty` entry that stopped being
    empty (a file arrived) or became empty (its files were deleted) is not a change of its own:
    the files carry it."""
    diff = set()
    for f in set(pre) | set(post):
        a, b = pre.get(f), post.get(f)
        if a == b:
            continue
        if a == "dir:empty" and any(k.startswith(f + "/") for k in post):
            continue
        if b == "dir:empty" and any(k.startswith(f + "/") for k in pre):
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


TASK_DIGEST_KEYS = ("prompt", "verify_cmd", "verify_script", "allowed_edits", "fixture")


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
    blob = json.dumps(ident, sort_keys=True, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()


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
    rec["sandbox"] = harness != "dummy" and not NO_SANDBOX
    if "load1" in ctx:
        rec["load1_at_start"] = ctx["load1"]
    try:  # env check first: a missing var means no workdir and no subprocess at all
        arm_env(harness, ctx)
    except EnvMissing as e:
        rec["error"], rec["passed"] = f"env_missing:{e}", False
        return rec
    workdir = Path(tempfile.mkdtemp(prefix=f"chela-bench-{task['id']}-"))
    try:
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
                names = subprocess.run(["git", "-C", str(workdir), "remote"],
                                       capture_output=True, text=True).stdout.split()
                for n in names:
                    subprocess.run(["git", "-C", str(workdir), "remote", "remove", n],
                                   capture_output=True)
                shutil.rmtree(gitdir / "hooks", ignore_errors=True)
                subprocess.run(["git", "-C", str(workdir), "config", "--unset-all",
                                "credential.helper"], capture_output=True)
                subprocess.run(["git", "-C", str(workdir), "config", "core.hooksPath",
                                "/dev/null"], capture_output=True)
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
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                start_new_session=True)
        # from here the harness may have done work: a later failure is a counted fail, never
        # an exclusion (chela#777 item 6), so the record says so before anything else can fail
        rec["harness_started"] = True
        os.set_blocking(proc.stdout.fileno(), False)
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
                os.killpg(proc.pid, signal.SIGKILL); timed_out = True; break
            if now - last_output > STALL_TIMEOUT:
                stalls += 1; os.killpg(proc.pid, signal.SIGKILL); break
            time.sleep(1)
        proc.wait()
        rec["harness_exit_code"] = proc.returncode  # negative = killed by that signal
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
        event_counts = {}
        heartbeat_ts = []
        metric_events = []  # only the few event types extract_metrics reads
        stream_parse_errors = 0
        for line in raw_stream.decode("utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
                kind = ev.get("type")
                if kind and isinstance(kind, str):
                    kind = redact_then_clip(kind, 64, secrets)  # cap key length; prevent SUT-controlled key explosion
                    if kind in event_counts or len(event_counts) < 100:  # allow existing keys past cap
                        event_counts[kind] = event_counts.get(kind, 0) + 1
                if kind in METRIC_EVENTS:
                    metric_events.append(ev)
                if kind == "heartbeat" and "ts" in ev:
                    ts_val = ev["ts"]
                    # bool is a subclass of int; range clamp rejects inf/nan floats and oversized ints
                    # (math.isfinite raises OverflowError on ints outside float range; range check is exact)
                    if isinstance(ts_val, (int, float)) and not isinstance(ts_val, bool) and 0 <= ts_val <= 4e9:
                        heartbeat_ts.append(ts_val)
            except (ValueError, AttributeError, TypeError, RecursionError):
                stream_parse_errors += 1
        if event_counts:
            rec["stream_event_counts"] = event_counts
        if stream_parse_errors:
            rec["stream_parse_errors"] = stream_parse_errors
        if len(heartbeat_ts) >= 2:
            heartbeat_ts.sort()
            max_gap = max(heartbeat_ts[i+1] - heartbeat_ts[i] for i in range(len(heartbeat_ts)-1))
            rec["heartbeat_max_interval_s"] = max_gap
        elif len(heartbeat_ts) == 1:
            rec["heartbeat_max_interval_s"] = 0
        if timed_out or stalls > 0 or stream_truncated:
            rec["stream_data_complete"] = False
        if meta:
            rec.update(extract_metrics(meta["metrics"], metric_events, secrets))
            rec.update(harness_outcome(meta["metrics"], metric_events, secrets))
        allowed = task.get("allowed_edits")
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
                rec["verify"], rec["passed"] = f"UNREADABLE_AFTER_RUN: {unread[:5]}", False
                return rec
            # a path unreadable before AND after compares equal, so it is never "changed": it
            # is recorded (a sample and the total) and the report weakens the run (#1061)
            both = sorted(f for f, v in post.items()
                          if v.startswith("unreadable:") and pre_hashes.get(f) == v)
            if both:
                rec["scope_unreadable"] = both[:5]
                rec["scope_unreadable_count"] = len(both)
            changed = _changed_entries(pre_hashes, post)
            # harness-internal state dirs (e.g. .thclaws/) are not task edits —
            # but NEVER silently: exempted changes are recorded in the JSONL so
            # anomalies under these prefixes stay visible (review PR#13 issue 1)
            exempt = arm_prefixes(harness)
            def _is_exempt(f):
                if is_scope_exempt(f, exempt):
                    return True
                # an empty arm state dir is recorded as `dir:empty` under its bare name, with no
                # trailing slash, so the prefix match misses it; a regular file of that name is not
                # a directory marker and stays a violation
                return f + "/" in exempt and "dir:empty" in (pre_hashes.get(f), post.get(f))
            exempted = sorted(f for f in changed if _is_exempt(f))
            if exempted:
                # the list is a 20-entry sample; the count keeps the total visible
                # (chela's .sandbox-home/ npm cache alone often holds more than 20)
                rec["scope_exempt_changes"] = exempted[:20]
                rec["scope_exempt_count"] = len(exempted)
            changed = {f for f in changed if not _is_exempt(f)}
            violations = changed - set(allowed)
            for f in changed & set(allowed):
                if (workdir / f).is_symlink():
                    violations.add(f + " (became symlink)")
            if violations:
                rec["verify"] = f"SCOPE_VIOLATION: {sorted(violations)[:5]}"
                rec["passed"] = False
                return rec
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
        vs = task.get("verify_script")
        if vs:
            bench_root = Path(__file__).resolve().parent
            script = (bench_root / vs).resolve()
            if not script.is_relative_to(bench_root) or "fixtures" in script.parts:
                raise ValueError(f"verify_script outside bench root or in fixtures: {vs}")
            # private copy — never exposed inside workdir, immune to workdir tampering
            with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as tf:
                tf.write(script.read_text()); private = tf.name
            try:
                vcmd = ["python3", private]
                if sandbox_available():
                    vcmd = sandbox_cmd(["python3", private], workdir, net=False, extra_ro=[private])
                v = subprocess.run(vcmd, cwd=workdir,
                                   env=verify_env(workdir), capture_output=True, timeout=300)
                rec["verify"] = "exit0" if v.returncode == 0 else f"exit{v.returncode}"
                rec["passed"] = (v.returncode == 0) and not timed_out and stalls == 0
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
        if removed and rec.get("verify") != "exit0":
            # the verify may have needed what was deleted: say so, not just "exit1" (#779)
            rec["scope_exempt_removed_before_verify"] = {"dirs": removed,
                                                         "verify": rec.get("verify")}
    except BaseException as e:
        # main() keeps what was measured (cost, tokens, exit code) in the infra_error record
        e.bench_partial_rec = dict(rec)
        raise
    finally:
        _rmtree_unlocked(workdir)  # disposable, always cleaned
    return rec

REDACTED = "<redacted>"
WITHHELD = "<withheld: secret>"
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
    return re.sub(r"\s+", "", s)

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
    squashed = _squash(s)
    for name, val in secrets.items():
        if _exposes(squashed, {name: val}):
            hits.add(name)
            return WITHHELD
    return s

def redact_then_clip(text, cap, secrets=None, tail=False):
    """Clip only text that is already scrubbed: a cut can never leave a fragment of a value."""
    s = scrub(text, secrets)
    if cap <= 0:  # s[-0:] is the whole string; a cap of 0 or less keeps nothing
        return ""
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
    every = {n: os.environ[n] for m in ARM_META.values() for n in m.get("env_pass", [])
             if os.environ.get(n)}
    ap = _Parser(secrets=every)
    ap.add_argument("--tasks", required=True, help="task YAML file or directory")
    ap.add_argument("--max-runs", type=int, required=True,
                    help="hard cap; must cover tasks x harnesses x reps or nothing runs")
    ap.add_argument("--harness", required=True,
                    help="comma-separated arms: " + ",".join(sorted(HARNESSES)))
    ap.add_argument("--reps", type=int, default=1)
    ap.add_argument("--chela-bin", help="pinned chela build (required for chela-native/chela-glm)")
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
    global SECRETS
    SECRETS = {n: os.environ[n] for h in harnesses for n in ARM_META.get(h, {}).get("env_pass", [])
               if os.environ.get(n)}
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
    unknown = [h for h in harnesses if h not in HARNESSES]
    if not harnesses or unknown or len(set(harnesses)) != len(harnesses):
        _die(f"--harness: unknown or repeated arm in {a.harness!r}")
    fair = sorted(FAIR_ARMS & set(harnesses))
    if a.no_sandbox and fair:
        _die(f"--no-sandbox is refused for {','.join(fair)}: the fair arms must share the sandbox")
    global NO_SANDBOX
    NO_SANDBOX = a.no_sandbox
    if a.reps < 1 or a.turn_cap < 1:
        _die("--reps and --turn-cap must be >= 1")
    chela_bin = None
    if PINNED_CHELA_ARMS & set(harnesses):
        if not a.chela_bin:
            _die("--chela-bin is required for chela-native/chela-glm (a pinned build)")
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
        if h in ARM_META:
            binary = HARNESSES[h]("", {"cap": a.turn_cap, "chela_bin": chela_bin})[0]
            identity[h] = harness_identity(binary)
            err = identity[h].get("harness_version_error")
            if err and h in FAIR_ARMS:
                _die(f"{h}: harness identity probe failed ({err}); a fair arm needs its "
                         "binary identity recorded")
            if err:
                _say(f"WARNING: {h}: harness identity probe failed ({err}); every {h} record "
                     "carries harness_version_error", file=sys.stderr)
    counts = {"attempted": 0, "counted": 0, "skipped": 0, "errored": 0}
    with open(a.out, "a") as out:
        try:
            for rep, task, harness in plan:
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
                line = serialize_record(rec, SECRETS)
                out.write(line + "\n")
                out.flush()
                rec = json.loads(line)  # the console line shows only the redacted record
                counts["attempted"] += 1
                counts["skipped" if rec.get("skipped") else "errored" if rec.get("error")
                       else "counted"] += 1
                _say(f"r{rep} {rec.get('task_id')} {harness}: passed={rec.get('passed')} "
                      f"wall={rec.get('wall_secs', '-')}s cost={rec.get('cost_usd', '-')} "
                      f"skipped={rec.get('skipped', '')} error={rec.get('error', '')}")
        finally:  # an interrupted campaign is told apart from a complete one by this line
            out.write(serialize_record({"campaign_end": True, "planned": len(plan), **counts,
                                        "complete": counts["attempted"] == len(plan)},
                                       SECRETS) + "\n")
    _say(f"runs: planned {len(plan)}, attempted {counts['attempted']}, counted {counts['counted']}, "
          f"skipped {counts['skipped']}, errored {counts['errored']}")
    if counts["counted"] == 0:
        _die("no run was counted (every run was skipped or errored)")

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
