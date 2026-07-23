# chela bench

Benchmark harness (Plan A T4, design §8.1). `run.py --tasks <yaml> --max-runs N --harness <name>`.
Caps + isolation are code-enforced: required flags, no retries, disposable cred-scrubbed
workdirs, verify_cmd allowlist, 600s stall detection. Task list: see tasks/ (15-task
list pending นุด approval before any baseline runs).

**BASELINE GATE:** full baseline runs are BLOCKED until the OS-sandbox issue (#3) closes.
Interim posture allows only: dummy harness tests + the capped 2-run smoke on self-mined fixtures.
