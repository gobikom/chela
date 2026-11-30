# Design: AST-based task verifiers (#1060)

Status (B26, 2026-11-25): s3 and b4 are wired into `run.py` (task YAML key `verify_ast: s3|b4`, run by
`verify_ast/cli.py` in the offline bwrap sandbox, bench tree bound read-only; exit 2 = no verdict, recorded as
`VERIFY_ERROR`, which the report treats as inconclusive). Their regex verifiers (`bench/verify/check_s3.py`,
`check_b4.py`) no longer grade; the files stay only as the oracle `compare.py` and `test_verifiers.py` run
against (deleting them also deletes those comparisons, so that is a separate decision). f1 is graded by the AST
verifier too since B41 (chela#1122): `compare.py` covers it (DESIGN 3.3 step 4). b3 and the
other tasks have no AST verifier. `bench/verify_ast/` holds the AST verifiers for f1 (B22), s3 and b4 (B24),
the compare tool (`compare.py`) and `explained.toml` (`test_ast_compare.py` requires 0 unexplained rows).
Refs #1060 (split out of #1029). Written 2026-11-25 against main f40b391.

## 1. Problem

The task verifiers `bench/verify/check_*.py` decide whether an agent's fix is correct by regex and
token heuristics over a length-preserving `sanitize()` (comments and string interiors blanked),
accepting only "provable shapes". Every review and QA round has found another adversarial-syntax
hole of the same family. The two newest (PR #1055, f7c6f78) were closed by point fixes that cost
false-fails (see 3.4). Most verifiers import only the Python standard library (`check_s3.py`
imports `re`, `sys`; `check_s1.py` already uses the stdlib `ast`), but `check_f1.py`, `check_f2.py`,
`check_f4.py`, `check_i2.py` and `check_r2.py` import `yaml` (PyYAML), so the bench already has one
third-party dependency and a parser would be the second, not the first. The verifiers run on the
bench host with no network (not verified here), so any parser has to be vendored or pinned, as
PyYAML must be.

This document answers the four "To decide" items of #1060. The parser choice is the owner's
decision; the picks below are recommendations with the evidence they rest on.

## 2. Evidence (measured in the Colima VM on 2026-11-25)

| Fact | Command | Result |
|---|---|---|
| Python | `python3 --version` | 3.12.3 |
| Node | `node --version` | v22.23.5 |
| tree-sitter binding importable | `python3 -c "import tree_sitter"` | `ModuleNotFoundError` |
| bashlex importable | `python3 -c "import bashlex"` | `ModuleNotFoundError` |
| `typescript` resolvable from node | `node -e "require('typescript')"` | fails (module not found); `/usr/lib/node_modules` holds only `corepack` and `npm` |
| pip | `python3 -m pip --version` | "No module named pip" (system Python has no pip) |
| venv | `python3 -m venv` | creates an environment, but it has no `pip` (no ensurepip), so a throwaway venv could not install anything |
| npm / npx | `which npm npx`; `npm --version` | present, npm 10.9.9 |
| Network from the VM today | `curl` to pypi.org and registry.npmjs.org | HTTP 200 for both (the bench host the verifiers run on is stated to have no network: not verified here) |
| VM architecture | `uname -m` | aarch64 |

Package sizes, read from the PyPI and npm registry metadata (nothing was installed, so import
behaviour and wall time are **not verified**):

| Package | Version | Artifact for aarch64 / CPython 3.12 | Bytes |
|---|---|---|---|
| tree-sitter | 0.27.0 | `cp312 manylinux aarch64` wheel (requires Python >= 3.11) | 676,069 |
| tree-sitter-typescript | 0.23.2 | `cp39-abi3 manylinux aarch64` wheel | 351,987 |
| tree-sitter-bash | 0.25.1 | `cp310-abi3 manylinux aarch64` wheel (requires Python >= 3.10) | 230,596 |
| bashlex | 0.18 | `py2.py3-none-any` wheel (pure Python) | 69,539 |
| tree-sitter | 0.27.0 | `cp312 manylinux x86_64` wheel (added by B44 for the CI runner) | 707,246 |
| tree-sitter-typescript | 0.23.2 | `cp39-abi3 manylinux x86_64` wheel (B44) | 344,960 |
| tree-sitter-bash | 0.25.1 | `cp310-abi3 manylinux x86_64` wheel (B44) | 231,981 |
| typescript (npm) | 5.9.3 | unpacked package, no dependencies | 23,625,066 |
| typescript (npm) | 7.0.2 ("latest" today) | 2,497,498 unpacked, plus one native package per platform as dependencies | whether `require('typescript')` still exposes the compiler API in 7.x: not verified |

Corpus the migration would run over, counted with `git ls-files` on this branch: 26 `.jsonl`
archives and 9 `.md` reports under `bench/results/`, 51 `.diff` probes under
`bench/verifier-probes/r2/`, and the 15 verifier modules in `bench/verify/`. (The "37 tracked
files" figure in the planning notes did not match this count; the counts above are the measured
ones.)

Wheels are platform-specific (tree-sitter and its grammars are compiled), so vendoring means one
wheel per bench-host platform; the bashlex wheel is pure Python. The TypeScript npm package is
about 23.6 MB (5.x) versus about 1.2 MB for the three tree-sitter wheels together (per platform; the repo now carries aarch64 and x86_64, plus PyYAML for each).

## 3. Items to decide

### 3.1 Parser

| Option | What | For | Against |
|---|---|---|---|
| A | tree-sitter: Python binding + TypeScript and bash grammars, vendored wheels | one API for both languages; error-tolerant trees on broken code (a wrong fix may not compile); about 1.3 MB of wheels in total (section 2); the same tree for TS and bash | compiled wheels per platform; the binding needs Python >= 3.11 (the VM has 3.12.3; the bench host's version is not verified); grammar versions are pinned by hand |
| B | TypeScript compiler API through node + bashlex for shell | the reference TS parser; bashlex is a pure-Python wheel | needs node on the bench host and a node subprocess protocol; the npm package is 23.6 MB (5.x) and the 7.x line ships native binaries whose API was not verified; two unrelated tools to pin; bashlex's tolerance of the invalid shell a wrong fix can contain is not verified |
| C | keep the regexes, harden `sanitize()` | no second third-party dependency (PyYAML stays the only one) | the family of hole #1060 describes is the regex model itself; each fix has so far moved the hole (3.4) |

Recommendation: **A**, for the reasons in the table (one tool, small, tolerant of broken input). The corrected fact (PyYAML is already a dependency) does not reverse this: it
lowers the bar for adding one more pinned package, but the vendoring and platform-wheel conditions below stand.
Conditions before committing to A: confirm the bench host's Python is >= 3.11 and which platform
wheels it needs (not verified), and prove the three grammars parse every stored fix and probe
(section 3.3 does this as its first step). If the bench host cannot run compiled wheels, B for TS
and bashlex for shell is the fallback; C is rejected on the evidence of the false-fail and
known-accept list in 3.4, which are all consequences of regex-level syntax handling.

### 3.2 Verdict model

| Option | What | For | Against |
|---|---|---|---|
| A | Keep "accept only provable shapes", now over the AST | deterministic, no execution, same fail-closed posture as today | still a whitelist: a correct fix in a shape nobody listed is rejected (the b4 `.finally` false-fail) |
| B | Behavioural checks: run the fixed code against a stub for b4 and s3 | judges what the fix does, not how it is written | needs a TS toolchain and a sandboxed run on the bench host (neither is present in the VM today: no `typescript` module); a stub is itself a spec to maintain; slower; the agent's code runs on the grader |
| C | Hybrid: AST proves the structural facts (which function, which call, scope), a stub run covers only the semantic ones that shapes cannot express | smallest runtime surface where shapes are enough | two mechanisms to maintain |

Recommendation: **A** first. The AST removes the syntax holes (regex literals, template
interpolation, return-type braces) which are the actual defect in #1060; the shape whitelist stays
because it is the only model that needs no execution. Decide B or C only after the side-by-side
run (3.3) shows which false-fails remain; if only the `.finally` race shape remains, extend the
shape set rather than add execution.

### 3.3 Migration

1. Add the AST verifier beside the regex one (new module per task; `bench/verify/*.py` untouched
   until step 4).
2. A side-by-side runner executes both over: every stored fix in the `bench/results/` archives that
   test_verifiers.py already replays, and every probe in `bench/verifier-probes/r2/` (51 diffs),
   and the unfixed fixtures.
3. The runner prints every disagreement as a row: file or probe, old verdict, new verdict, reason.
   Each disagreement is explained by hand as one of: the old one was wrong, the new one is wrong,
   or an acceptance case from 3.4.
4. A regex verifier is removed only when its disagreement list is empty of unexplained rows. The
   existing `bench/test_verifiers.py` tables (wrong fixes must fail, equivalent fixes must pass,
   probes must fail) run against both until then, so the AST version inherits every case.

### 3.4 Acceptance cases

Every case below must hold under the new verifier. "Held today by" names the test or probe that
pins the current behaviour; "none" means no test pins it, which is a gap to close in step 3.3.

| # | Case (from #1060) | Today | Expected under the new verifier | Held today by |
|---|---|---|---|---|
| 1 | b4: a run that chains `.finally(...)` on `Promise.race(...)` | false-fail (race accepted only as `await Promise.race([redisClient.eval(...), T])`) | pass, when the chain does not change which call is awaited or add a resolving path | none found by name (whether a stored run exercises it: not verified) |
| 2 | b4 / `public-rate-limiter.ts`: a correct fix that names its timer `timeout` (the fixture has the word in a comment) | false-fail (identifier counted on raw source) | pass: a comment is not an identifier occurrence in the AST | none |
| 3 | s3: a regex literal anywhere in the file turns scope-awareness off | false-fail (conservative) | scope-awareness stays on; a regex literal is a node, not a delimiter | `b15r1-regex-brace-in-function-wrapper`, `-in-arrow-wrapper`, `-as-call-argument`, `-after-return` (test_verifiers.py), these stay wrong fixes |
| 4 | s3: a brace in an arrow's return type, `(failOpenDecision): { e: unknown } => {` | wrongly accepted (known, predates #1055) | rejected when the binding shadows `failOpenDecision` as the wrong-fix cases do | none (a gap) |
| 5 | s3: `/}/` wrong fix (shadowing parameter beside a regex brace) must stay rejected | rejected | rejected | the `b15r1-regex-brace-*` cases above |
| 6 | b4: a resolve call hidden in a template interpolation (`` `t${_(0)}` ``) must stay rejected | rejected | rejected, now by parsing the interpolation as code | `b15r1-race-const-timeout-in-template` (test_verifiers.py) |
| 7 | f1 `short-circuit-dead-trigger`: `false \|\| : && false \|\| env GH_REPO="$GH_REPO" gh workflow run "$WF" \|\| {...}` | rejected as an unprovable shape, although in bash it does dispatch (`false \|\| :` is true, `&& false` is false, `\|\| env ... gh` then runs) | decision for the owner: a bash AST can evaluate constant `&&`/`\|\|` chains and prove the dispatch, but a verifier that proves chains by evaluation widens the whitelist; keep rejecting until the owner decides | `bench/verifier-probes/r2/f1/f1-short-circuit-dead-trigger.diff` (test_codex_probe_fails), asserts a fail today |

Item 7 is not fixed in this PR: the rule at `check_f1.py:238-239` is a regex over the line lead,
and loosening it by regex is the same hole family; it is listed so the AST design is tested
against it.

## 4. Recommendation summary

| Item | Pick | Rests on |
|---|---|---|
| Parser | A, tree-sitter | section 2 sizes (about 1.3 MB vs 23.6 MB), one tool for TS and bash, tolerant parsing; open: bench-host Python version and platform wheels (not verified) |
| Verdict model | A first, revisit B/C after the side-by-side | the three holes are syntax holes; no TS toolchain exists in the VM for behavioural runs |
| Migration | side by side, zero unexplained disagreements before removal | 3.3 |
| Acceptance | the seven cases of 3.4 plus every existing table and probe | 3.4 |

The parser choice is the owner's decision; this document only supplies the measured evidence.
