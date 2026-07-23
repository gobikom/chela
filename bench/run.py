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
import argparse, json, os, shlex, shutil, signal, subprocess, sys, tempfile, time
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("pyyaml is required: pip install pyyaml")

STALL_TIMEOUT = 600
HARNESSES = {
    "claude-code": lambda prompt: ["claude", "-p", prompt, "--output-format", "stream-json", "--verbose"],
    "codex":       lambda prompt: ["codex", "exec", prompt],
    "thclaws":     lambda prompt: ["thclaws", "-p", prompt],
    "chela":       lambda prompt: ["chela", "-p", prompt],  # stub — not implemented in Phase 0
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
    for req in ("id", "prompt", "verify_cmd"):
        if req not in t:
            sys.exit(f"task {path}: missing required field '{req}'")
    return t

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
        timeout = int(task.get("timeout_secs", 1800))
        cmd = HARNESSES[harness](task["prompt"])
        env = harness_env()
        t0 = time.time()
        stalls, timed_out = 0, False
        proc = subprocess.Popen(cmd, cwd=workdir, env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, start_new_session=True)
        os.set_blocking(proc.stdout.fileno(), False)
        last_output = time.time()
        while proc.poll() is None:
            chunk = proc.stdout.read() or b""
            now = time.time()
            if chunk:
                last_output = now
            if now - t0 > timeout:
                os.killpg(proc.pid, signal.SIGKILL); timed_out = True; break
            if now - last_output > STALL_TIMEOUT:
                stalls += 1; os.killpg(proc.pid, signal.SIGKILL); break
            time.sleep(1)
        proc.wait()
        rec["wall_secs"] = round(time.time() - t0, 1)
        rec["timed_out"] = timed_out
        rec["stall_events"] = stalls
        vtok = shlex.split(task["verify_cmd"])
        if not vtok or os.sep in vtok[0] or vtok[0] not in VERIFY_ALLOWLIST:
            rec["verify"] = "REJECTED_CMD"; rec["passed"] = False
        else:
            try:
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
    ap.add_argument("--fixture-root", default="bench/fixtures")
    a = ap.parse_args()
    tp = Path(a.tasks)
    tasks = [load_task(p) for p in (sorted(tp.glob("*.yaml")) if tp.is_dir() else [tp])]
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
            out.write(json.dumps(rec) + "\n")
            print(f"{rec['task_id']}: passed={rec['passed']} "
                  f"wall={rec.get('wall_secs', '-')}s stalls={rec.get('stall_events', '-')} "
                  f"error={rec.get('error', '')}")
    print(f"total runs attempted: {runs}")

if __name__ == "__main__":
    main()
