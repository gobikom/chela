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
"""
import argparse, difflib, hashlib, json, os, shlex, shutil, signal, subprocess, sys, tempfile, time
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("pyyaml is required: pip install pyyaml")

STALL_TIMEOUT = 600
STREAM_MAX_BYTES = 8 * 1024 * 1024  # cap stream accumulation to prevent OOM on verbose harnesses
CHELA_AGENT_SDK_BIN = "/home/goko/repos/agents/chela/target/release/chela"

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
            sys.exit(f"task {path}: missing required field '{req}'")
    if "verify_cmd" not in t and "verify_script" not in t:
        sys.exit(f"task {path}: needs verify_cmd or verify_script")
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
    # chela's bash tool sets HOME/TMPDIR to <cwd>/.sandbox-home and <cwd>/.sandbox-tmp
    # (claw-code runtime bash.rs, sandbox.rs), so npm/node caches land in the workdir.
    # Exempt from scope, but recorded in scope_exempt_changes like .codex/.
    "chela-native":    {"rw": [], "ro": [], "ro_chela_bin": True,
                        "scope_exempt": [".sandbox-home/", ".sandbox-tmp/"]},
    "chela-glm":       {"rw": [], "ro": [], "ro_chela_bin": True,
                        "scope_exempt": [".sandbox-home/", ".sandbox-tmp/"]},
    "codex":       {"rw": ["~/.codex"], "ro": ["~/.npm-global"],
                    "scope_exempt": [".codex/"]},
    "thclaws":     {"rw": ["~/.thclaws", "~/.claude/.credentials.json"],
                    "ro": ["~/ops/bin", "~/repos/agents/thclaws/target/release/thclaws"],
                    "scope_exempt": [".thclaws/"]},
    "chela-agent-sdk": {"rw": [], "ro": ["~/.claude/.credentials.json", CHELA_AGENT_SDK_BIN]},
}
DEFAULT_PROFILE = {"rw": [], "ro": []}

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

def wait_for_load(load_max, wait_max, read=None, sleep=time.sleep):
    """Wait while the 1-min loadavg is above load_max. Returns (ok, last_load); ok is False
    once wait_max seconds have been spent waiting and the load is still above the bar."""
    read = read or read_load1
    waited = 0.0
    load = read()
    while load > load_max:
        if waited >= wait_max:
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
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    out["harness_sha256"] = h.hexdigest()
    try:
        v = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=30)
        out["harness_version"] = (v.stdout or v.stderr).strip().splitlines()[0][:200]
    except (OSError, subprocess.TimeoutExpired, IndexError) as e:
        out["harness_version_error"] = type(e).__name__
    return out

def _int(v):
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None

def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0 else None

def extract_metrics(kind, events):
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
            if isinstance(init.get("model"), str):
                m["model_reported"] = init["model"][:80]
        cost_key, calls_key, calls_kind = "total_cost_usd", "num_turns", "num_turns"
    else:
        start = last.get("process_start") or {}
        for field in ("mcp_server_count", "skill_count"):
            if _int(start.get(field)) is not None:
                m[field] = start[field]
        if isinstance(start.get("model"), str):
            m["model_reported"] = start["model"][:80]
        src, src_name = last.get("process_end"), "process_end"
        cost_key, calls_key, calls_kind = "total_cost_usd", None, "provider_responses"
        if sub_costs:
            m["subagent_cost_usd"] = round(sum(sub_costs), 6)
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
        if denom:
            m["cache_hit_pct"] = round(100.0 * tokens["cache_read"] / denom, 1)
    if _num(src.get(cost_key)) is not None:
        m["cost_usd"] = src[cost_key]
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

def harness_outcome(kind, events):
    """What the harness itself said about how it ended: a fatal `error` event, Claude
    Code's result.is_error/subtype, chela's process_end.exit_code."""
    o = {}
    last = {}
    for ev in events:
        t = ev.get("type")
        if t == "error" and ev.get("fatal") is True:
            o["harness_error"] = f"error:{str(ev.get('code') or 'fatal')[:60]}"
        elif t in ("result", "process_end"):
            last[t] = ev
    if kind == "cc" and "result" in last:
        res = last["result"]
        subtype = res.get("subtype")
        if res.get("is_error") is True or (isinstance(subtype, str) and subtype != "success"):
            o["harness_error"] = f"result:{str(subtype)[:60]}"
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

def snap_text(fp: Path) -> str:
    """Bounded, exception-safe, binary-aware read for edit_diff snapshots.
    Markers keep diffs meaningful without ever aborting the run record."""
    try:
        if fp.is_symlink():
            # NEVER follow: harness could point the watched file at any host
            # path and have unsandboxed run.py exfiltrate it into the JSONL
            return f"<symlink-not-followed:{os.readlink(fp)[:120]}>\n"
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
    entries (target-hash) so agent-created symlinks show up in scope diffs."""
    out = {}
    for p in root.rglob("*"):
        rel = str(p.relative_to(root))
        if p.is_symlink():
            out[rel] = "symlink:" + hashlib.sha256(os.readlink(p).encode()).hexdigest()[:16]
            continue
        if not p.is_file():
            continue
        h = hashlib.sha256()
        size = p.stat().st_size
        with p.open("rb") as fh:
            if size > TREE_HASH_MAX:
                h.update(fh.read(65536))
                h.update(str(size).encode())
            else:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
        out[rel] = h.hexdigest()
    return out

def run_one(task: dict, harness: str, fixture_root: Path, ctx: dict) -> dict:
    rec = {"run_id": f"{task['id']}-{harness}-r{ctx['rep']}-{int(time.time())}", "task_id": task["id"],
           "harness": harness, "rep": ctx["rep"], "started": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
           "turn_cap": ctx["cap"]}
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
        rec["fixture_claude_files"] = fixture_claude_files(workdir)
        watched = list(task.get("allowed_edits") or [])
        pre_snap = {}
        for f in watched:
            pre_snap[f] = snap_text(workdir / f)
        timeout = int(task.get("timeout_secs", 1800))
        cmd, env = build_run_cmd(harness, task["prompt"], workdir, ctx)
        t0 = time.time()
        stalls, timed_out = 0, False
        proc = subprocess.Popen(cmd, cwd=workdir, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                start_new_session=True)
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
        diffs = []
        for f in watched:
            post_text = snap_text(workdir / f)
            if post_text != pre_snap[f]:
                diffs.append("".join(difflib.unified_diff(
                    pre_snap[f].splitlines(keepends=True),
                    post_text.splitlines(keepends=True),
                    fromfile=f"a/{f}", tofile=f"b/{f}", n=3)))
        if diffs:
            rec["edit_diff"] = "".join(diffs)[:20000]  # cap 20KB per record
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
                    kind = kind[:64]  # cap key length; prevent SUT-controlled key explosion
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
            rec.update(extract_metrics(meta["metrics"], metric_events))
            rec.update(harness_outcome(meta["metrics"], metric_events))
        allowed = task.get("allowed_edits")
        if allowed is not None and harness == "dummy":
            # dummy harness writes its own marker file; exempt it (dummy-only)
            allowed = list(allowed) + ["harness-output.txt"]
        if allowed is not None:
            post = tree_hashes(workdir)
            changed = {f for f in set(pre_hashes) | set(post)
                       if pre_hashes.get(f) != post.get(f)}
            # harness-internal state dirs (e.g. .thclaws/) are not task edits —
            # but NEVER silently: exempted changes are recorded in the JSONL so
            # anomalies under these prefixes stay visible (review PR#13 issue 1)
            exempt = tuple(HARNESS_PROFILES.get(harness, {}).get("scope_exempt", ()))
            # __pycache__ appears at ANY depth whenever a fixture .py runs —
            # universal component-match exemption (recorded, never silent)
            # vitest writes node_modules/.vitest-cache/ whenever tests run (#795).
            # Only that pair is exempt: other node_modules edits (a patched
            # dependency) still count as scope violations.
            def _is_exempt(f):
                if exempt and f.startswith(exempt):
                    return True
                parts = f.split("/")
                if "__pycache__" in parts:
                    return True
                return any(a == "node_modules" and b == ".vitest-cache"
                           for a, b in zip(parts, parts[1:]))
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
            return rec
        vtok = shlex.split(task["verify_cmd"])
        if not vtok or os.sep in vtok[0] or vtok[0] not in VERIFY_ALLOWLIST:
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
    finally:
        shutil.rmtree(workdir, ignore_errors=True)  # disposable, always cleaned
    return rec

def main():
    ap = argparse.ArgumentParser()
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
    unknown = [h for h in harnesses if h not in HARNESSES]
    if not harnesses or unknown or len(set(harnesses)) != len(harnesses):
        sys.exit(f"--harness: unknown or repeated arm in {a.harness!r}")
    fair = sorted(FAIR_ARMS & set(harnesses))
    if a.no_sandbox and fair:
        sys.exit(f"--no-sandbox is refused for {','.join(fair)}: the fair arms must share the sandbox")
    global NO_SANDBOX
    NO_SANDBOX = a.no_sandbox
    if a.reps < 1 or a.turn_cap < 1:
        sys.exit("--reps and --turn-cap must be >= 1")
    chela_bin = None
    if PINNED_CHELA_ARMS & set(harnesses):
        if not a.chela_bin:
            sys.exit("--chela-bin is required for chela-native/chela-glm (a pinned build)")
        chela_bin = os.path.realpath(os.path.expanduser(a.chela_bin))
        if chela_bin == os.path.realpath(os.path.expanduser("~/ops/bin/chela")):
            sys.exit("--chela-bin must be a pinned build, not ~/ops/bin/chela (deploys move it)")
        if not (os.path.isfile(chela_bin) and os.access(chela_bin, os.X_OK)):
            sys.exit(f"--chela-bin {chela_bin}: not an executable file")
    tp = Path(a.tasks)
    tasks = [load_task(p) for p in (sorted(tp.rglob("*.yaml")) if tp.is_dir() else [tp])]
    plan = plan_runs(tasks, harnesses, a.reps)
    if len(plan) > a.max_runs:
        sys.exit(f"ABORT: campaign needs {len(plan)} runs ({len(tasks)} tasks x "
                 f"{len(harnesses)} arms x {a.reps} reps) but --max-runs is {a.max_runs}")
    identity = {}
    for h in harnesses:
        if h in ARM_META:
            binary = HARNESSES[h]("", {"cap": a.turn_cap, "chela_bin": chela_bin})[0]
            identity[h] = harness_identity(binary)
    runs = 0
    with open(a.out, "a") as out:
        for rep, task, harness in plan:
            runs += 1
            ok, load = wait_for_load(a.load_max, a.load_wait_max)
            ctx = {"cap": a.turn_cap, "chela_bin": chela_bin, "nice": a.nice, "rep": rep,
                   "load1": round(load, 2), "identity": identity.get(harness)}
            if not ok:
                rec = {"task_id": task["id"], "harness": harness, "rep": rep, "skipped": "load",
                       "load1_at_start": ctx["load1"], "passed": False}
            else:
                try:
                    rec = run_one(task, harness, Path(a.fixture_root), ctx)
                except Exception as e:  # one bad task must not kill the batch
                    rec = {"task_id": task.get("id", "?"), "harness": harness, "rep": rep,
                           "error": f"{type(e).__name__}: {e}", "passed": False}
            try:
                line = json.dumps(rec, allow_nan=False)
            except (ValueError, TypeError):
                line = json.dumps({"task_id": rec.get("task_id", "?"), "harness": harness,
                                   "rep": rep, "error": "unserializable_record", "passed": False})
            out.write(line + "\n")
            out.flush()
            print(f"r{rep} {rec['task_id']} {harness}: passed={rec['passed']} "
                  f"wall={rec.get('wall_secs', '-')}s cost={rec.get('cost_usd', '-')} "
                  f"skipped={rec.get('skipped', '')} error={rec.get('error', '')}")
    print(f"total runs attempted: {runs}")

if __name__ == "__main__":
    main()
