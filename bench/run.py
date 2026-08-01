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
import argparse, atexit, difflib, hashlib, json, os, shlex, shutil, signal, subprocess, sys, tempfile, time
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("pyyaml is required: pip install pyyaml")

STALL_TIMEOUT = 600
STREAM_MAX_BYTES = 8 * 1024 * 1024  # cap stream accumulation to prevent OOM on verbose harnesses
HARNESSES = {
    # Model pinning (design §8.1 same-model control): claude-code + thclaws both run
    # claude-sonnet-5 via claude-sub. codex CANNOT run Claude models — it is a
    # different-model REFERENCE arm (gpt-5.5), documented deviation.
    "claude-code": lambda prompt: ["claude", "-p", prompt, "--model", "claude-sonnet-5", "--output-format", "stream-json", "--verbose", "--permission-mode", "acceptEdits"],
    "codex":       lambda prompt: ["codex", "exec", "--full-auto", "--skip-git-repo-check", prompt],
    "thclaws":     lambda prompt: ["thclaws", "-p", prompt, "-m", "agent/claude-sonnet-5"],
    "chela":       lambda prompt: ["/home/openclaw/repos/agents/chela/target/release/chela", "-p", prompt, "--output-format", "stream-json", "--model", "agent/claude-sonnet-5", "--policy", "allow-all"],
    "dummy":       lambda prompt: ["sh", "-c", "echo dummy-harness-ran > harness-output.txt"],
}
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

# Per-harness sandbox profiles. claude-code: exact-file binds (PR#7 security posture).
# codex/thclaws: whole auth dir RW — layouts are opaque; acceptable for TRUSTED-SUT
# baselines only (adversarial scope stays gated on issue #3 follow-ups).
HARNESS_PROFILES = {
    "claude-code": {"rw": ["~/.claude/.credentials.json"], "ro": ["~/.npm-global"],
                    "claude_json_throwaway": True},
    "codex":       {"rw": ["~/.codex"], "ro": ["~/.npm-global"],
                    "scope_exempt": [".codex/"]},
    "thclaws":     {"rw": ["~/.thclaws", "~/.claude/.credentials.json"],
                    "ro": ["~/ops/bin", "~/repos/agents/thclaws/target/release/thclaws"],
                    "scope_exempt": [".thclaws/"]},
    "chela":       {"rw": [],
                    "ro": ["~/.claude/.credentials.json",
                           "~/repos/agents/chela/target/release/chela"]},
}
DEFAULT_PROFILE = {"rw": [], "ro": []}

def sandbox_cmd(inner, workdir, net, extra_ro=(), auth=False, harness=None):
    """Wrap a command in bwrap: empty tmpfs HOME + minimal binds. Everything
    outside workdir is invisible or read-only. net=False adds --unshare-net
    (verify commands run offline). auth=True (harness only) binds EXACTLY the
    CLI token file RW + a THROWAWAY copy of ~/.claude.json — never settings.json,
    hooks, CLAUDE.md, commands/ or skills/, so a sandboxed agent cannot poison
    future host sessions (security review PR#7 High #1)."""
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
    for m in profile["ro"]:
        pth = os.path.expanduser(m)
        if os.path.exists(pth):
            cmd += ["--ro-bind", pth, pth]
    if auth:
        for m in profile["rw"]:
            pth = os.path.expanduser(m)
            if os.path.exists(pth):
                cmd += ["--bind", pth, pth]
        cj = os.path.expanduser("~/.claude.json")
        if profile.get("claude_json_throwaway") and os.path.exists(cj):
            # throwaway copy: CLI reads real config, writes are discarded with
            # the copy — MCP-list/trust-flag poisoning cannot reach the host
            tf = tempfile.NamedTemporaryFile("w", suffix=".claude.json", delete=False)
            shutil.copyfile(cj, tf.name)
            _THROWAWAYS.append(tf.name)
            cmd += ["--bind", tf.name, cj]
    for pth in extra_ro:
        cmd += ["--ro-bind", str(pth), str(pth)]
    cmd += ["--bind", str(workdir), str(workdir), "--chdir", str(workdir)]
    return cmd + list(inner)

def sandbox_available():
    return shutil.which("bwrap") is not None

NO_SANDBOX = False
_THROWAWAYS = []
atexit.register(lambda: [os.unlink(f) for f in _THROWAWAYS if os.path.exists(f)])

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

def run_one(task: dict, harness: str, fixture_root: Path) -> dict:
    rec = {"run_id": f"{task['id']}-{harness}-{int(time.time())}", "task_id": task["id"],
           "harness": harness, "started": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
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
        watched = list(task.get("allowed_edits") or [])
        pre_snap = {}
        for f in watched:
            pre_snap[f] = snap_text(workdir / f)
        timeout = int(task.get("timeout_secs", 1800))
        cmd = HARNESSES[harness](task["prompt"])
        env = harness_env()
        if harness != "dummy" and not NO_SANDBOX:
            if not sandbox_available():
                raise RuntimeError("bwrap not available — real harnesses require the OS sandbox (issue #3)")
            cmd = sandbox_cmd(cmd, workdir, net=True, auth=True, harness=harness)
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
            def _is_exempt(f):
                if exempt and f.startswith(exempt):
                    return True
                return "__pycache__" in f.split("/")
            exempted = sorted(f for f in changed if _is_exempt(f))
            if exempted:
                rec["scope_exempt_changes"] = exempted[:20]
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
    ap.add_argument("--max-runs", type=int, required=True)
    ap.add_argument("--harness", required=True, choices=sorted(HARNESSES))
    ap.add_argument("--out", default="results.jsonl")
    ap.add_argument("--no-sandbox", action="store_true",
                    help="operator-only escape hatch; NEVER read from task files")
    ap.add_argument("--fixture-root", default="bench/fixtures")
    a = ap.parse_args()
    global NO_SANDBOX
    NO_SANDBOX = a.no_sandbox
    tp = Path(a.tasks)
    tasks = [load_task(p) for p in (sorted(tp.rglob("*.yaml")) if tp.is_dir() else [tp])]
    runs = 0
    with open(a.out, "a") as out:
        for task in tasks:
            if runs >= a.max_runs:
                print(f"ABORT: --max-runs {a.max_runs} reached", file=sys.stderr)
                break
            runs += 1
            try:
                rec = run_one(task, a.harness, Path(a.fixture_root))
            except Exception as e:  # one bad task must not kill the batch
                rec = {"task_id": task.get("id", "?"), "harness": a.harness,
                       "error": f"{type(e).__name__}: {e}", "passed": False}
            try:
                line = json.dumps(rec, allow_nan=False)
            except (ValueError, TypeError):
                line = json.dumps({"task_id": rec.get("task_id", "?"), "harness": a.harness,
                                   "error": "unserializable_record", "passed": False})
            out.write(line + "\n")
            print(f"{rec['task_id']}: passed={rec['passed']} "
                  f"wall={rec.get('wall_secs', '-')}s stalls={rec.get('stall_events', '-')} "
                  f"error={rec.get('error', '')}")
    print(f"total runs attempted: {runs}")

if __name__ == "__main__":
    main()
