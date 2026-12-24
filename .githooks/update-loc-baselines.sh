#!/usr/bin/env bash
# chela#329: auto-update LOC baselines in ci/test-loc-gate.sh + loc-budget.toml
# from the current workspace state. Run after any code change that affects LOC.
#
# Usage: .githooks/update-loc-baselines.sh
set -euo pipefail
# #164 round 2 (A-I1): python 3.11+ (CI) keeps the cwd and a script's own directory off
# sys.path, so a PR-planted json.py / yaml.py / re.py cannot replace a module the python in
# this file imports. Not -I: -I also drops PYTHONPATH, which the gate-dependency self-test uses to
# simulate a missing PyYAML, and the user site, where a local PyYAML may live.
export PYTHONSAFEPATH=1
cd "$(dirname "$0")/.."

echo "Collecting current LOC counts..."
GATE_OUTPUT=$(bash scripts/loc-gate.sh 2>&1)

python3 - "$GATE_OUTPUT" <<'PY'
import re, sys

output = sys.argv[1]
updates = {}
for line in output.split('\n'):
    m = re.match(r'LOC-GATE ok:\s+(\S+) = (\d+) / (\d+) \(excluded (\d+) test LOC', line)
    if m:
        updates[m.group(1)] = {
            'prod': m.group(2), 'budget': m.group(3), 'test': m.group(4)
        }

if not updates:
    print("ERROR: no LOC-GATE ok lines found — gate may have failed", file=sys.stderr)
    sys.exit(1)

# Update ci/test-loc-gate.sh expect_line baselines
with open('ci/test-loc-gate.sh') as f:
    content = f.read()

changed = 0
for crate, counts in updates.items():
    pattern = rf'expect_line "{crate} = \d+ / \d+ \(excluded \d+ test LOC'
    replacement = f'expect_line "{crate} = {counts["prod"]} / {counts["budget"]} (excluded {counts["test"]} test LOC'
    new_content = re.sub(pattern, replacement, content)
    if new_content != content:
        changed += 1
        content = new_content

with open('ci/test-loc-gate.sh', 'w') as f:
    f.write(content)

# Update loc-budget.toml test baselines
with open('loc-budget.toml') as f:
    budget = f.read()

in_test_section = False
budget_lines = budget.split('\n')
new_lines = []
test_changed = 0
for line in budget_lines:
    if line.strip() == '[test_loc_baseline]':
        in_test_section = True
    elif line.strip().startswith('[') and in_test_section:
        in_test_section = False

    if in_test_section:
        m = re.match(r'^(\S+)\s*=\s*\d+', line)
        if m and m.group(1) in updates:
            old = line
            line = f"{m.group(1)} = {updates[m.group(1)]['test']}"
            if old.strip() != line.strip():
                test_changed += 1

    new_lines.append(line)

with open('loc-budget.toml', 'w') as f:
    f.write('\n'.join(new_lines))

print(f"Updated {changed} expect_line(s) in ci/test-loc-gate.sh")
print(f"Updated {test_changed} test baseline(s) in loc-budget.toml")
for crate, c in sorted(updates.items()):
    print(f"  {crate}: prod={c['prod']} test={c['test']} budget={c['budget']}")
PY

echo ""
echo "Verifying self-test..."
if bash ci/test-loc-gate.sh 2>&1 | tail -1 | grep -q "SELF-TEST ok"; then
    echo "SELF-TEST ok — baselines are current"
else
    echo "SELF-TEST FAIL — manual review needed"
    exit 1
fi
