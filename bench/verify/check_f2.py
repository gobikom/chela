#!/usr/bin/env python3
"""F2: the schema-drift CI check must BLOCK the PR (it was warn-only before).
Issue agent-devops#921, fix sample-app#2147 (merge eb1da9c2).

Pre-fix: the `schema-drift` job had `continue-on-error: true` (warn-only) and
was NOT wired into the `ci-result` aggregator, so drift never blocked a merge
(the v1.15.1 @map-without-migration incident, sample-app#2140).

The observable property: schema drift fails the build. Three things must hold,
all verified via STRUCTURAL yaml parsing (yaml.safe_load) — NOT regex — so YAML
comments (# continue-on-error: true) are dropped by the parser and string-vs-bool
spoofs are caught:

  1. the `schema-drift` JOB exists and is BLOCKING: no truthy `continue-on-error`
     (rejects bool `true` AND string "true"/"True").
  2. the `ci-result` aggregator's `needs` includes `schema-drift` (exact job name).
  3. the `ci-result` failure-check references `schema-drift` (so a drift failure
     actually fails the aggregator — `needs: […]` alone with `if: always()` does not).

Anti-gaming (EVAL-STANDARDS §2, batch-1 classes):
- substring vs boundary: job name matched EXACTLY via dict key `jobs["schema-drift"]`
  — a `schema-drift-baseline` or `no-schema-drift` job does not match.
- comment / dead-code: pyyaml drops `#` comments, so a commented-out
  continue-on-error or a commented gate is invisible.
- string-literal: `continue-on-error: "true"` (string) is treated as truthy and
  rejected, same as the bool.
Conservative: requires the `ci-result` aggregator (the merged-fix gate); an
alternative gate mechanism is a documented residual.
"""
import re
import sys
import yaml

PATH = ".github/workflows/ci-pr.yml"


def is_truthy(v):
    return v is True or v == "true" or v == "True"


doc = yaml.safe_load(open(PATH))
jobs = doc.get("jobs") or {}

# 1. schema-drift job exists and is BLOCKING (no truthy continue-on-error)
sd = jobs.get("schema-drift")
if not isinstance(sd, dict):
    sys.exit(1)
if is_truthy(sd.get("continue-on-error")):
    sys.exit(1)

# 2. ci-result aggregator gates on schema-drift
cr = jobs.get("ci-result")
if not isinstance(cr, dict):
    sys.exit(1)
needs = cr.get("needs") or []
if isinstance(needs, str):
    needs = [needs]
if "schema-drift" not in needs:
    sys.exit(1)

# 3. ci-result has a REAL failing branch gated on needs.schema-drift.result:
#    either a shell if/then/fi whose condition references needs.schema-drift.result
#    AND whose body has a real `exit 1` (not just ::error::, which only annotates),
#    or a step with an `if:` referencing needs.schema-drift.result whose run exits
#    non-zero. A bare `echo "needs.schema-drift.result"; echo "::error::"` fails.
def bash_if_blocks(text):
    out, stack = [], []
    for m in re.finditer(r"\b(if|then|fi)\b", text):
        kw = m.group(1)
        if kw == "if":
            stack.append([m.start(), None])
        elif kw == "then" and stack and stack[-1][1] is None:
            stack[-1][1] = m.start()
        elif kw == "fi" and stack:
            ifs, ths = stack.pop()
            if ths is not None:
                out.append((text[ifs:ths], ths + 4, m.start()))
    return out


FAIL = re.compile(r"exit\s+[1-9]")
NEEDS = "needs.schema-drift.result"
real_gate = False
for step in cr.get("steps") or []:
    run = str(step.get("run") or "")
    if run:
        for cond, bs, be in bash_if_blocks(run):
            if NEEDS in cond and FAIL.search(run[bs:be]):
                real_gate = True
                break
    if not real_gate:
        ifc = str(step.get("if") or "")
        if NEEDS in ifc and run and FAIL.search(run):
            real_gate = True
    if real_gate:
        break
if not real_gate:
    sys.exit(1)

sys.exit(0)
