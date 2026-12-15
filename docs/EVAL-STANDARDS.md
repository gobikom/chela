# EVAL-STANDARDS — fixture & checker bar for chela bench tasks

Distilled from the PR #4/#7 adversarial review cycles (4 + 2 rounds, 2026-07-24).
Every new benchmark task (the 13 remaining approved tasks and beyond) MUST meet
this bar before it enters the suite. The reviewer's framing is the law here:

> "Red-on-prefix / green-on-real-fix proves the checker works for *cooperative*
> fixes — the actual threat model for a benchmark grading AI agents is
> *adversarial or lazy* ones."

## 1. Fixture standards

- **Synthetic source:** a fixture is written for the bench (see
  `bench/fixtures/README.md`): it models the pre-fix state of a real bug class
  in an invented app, never a snapshot of a third-party or private repository.
- **Denylist (AC9):** no `.env*`, `*secret*`, `*token*`, `*.pem`, `*.key`,
  `.git/config`, credentialed remotes or real hostnames in a fixture; use
  `.example` domains.
- **No hardlinks** (`st_nlink > 1` is rejected at copy), no symlinks escaping the
  fixture tree (rejected at copy).
- **Scope:** smallest tree that makes the task realistic. Single-file scope is
  fine for smoke-class tasks; declare `allowed_edits` explicitly.
- The known-fix diff is NEVER shown to the harness — prompt = issue text only.

## 2. Checker standards (verify_script)

- **Self-contained python3** — the runner executes a PRIVATE temp copy; no
  sibling imports, no filesystem assumptions beyond cwd=workdir.
- **Behavior-property, not diff-matching:** accept every implementation that
  satisfies the bug's observable property. Known trap (B1 incident): the agent
  fixed the bug correctly at a different site and the checker false-negatived —
  budget review time for "where else could a correct fix live?"
- **Mandatory anti-gaming set** (each defeated a real reviewer exploit):
  1. length-preserving `sanitize()` — comments AND string/template interiors
     blanked in one lexer pass (string content spoofing, `//`-in-string,
     quotes-in-comment all covered); escape pairs bounds-checked at EOF
  2. matched guard must be a REAL `\bif\s*\(` token (not a substring inside
     `notify`/`verify`), condition must not contain boolean literals
     (`|| true`, `if (false)`), and the throw/effect must live INSIDE the
     matched if's own brace block — never "within N chars"
  3. case labels are string literals — locate them on the ORIGINAL text using
     the length-preserving offsets, analyze code on the sanitized text
- **Conservative direction:** when an alternative acceptance path is gameable
  (B2's disconnect-before-exit was defeatable with dead branches), NARROW the
  property instead of patching the game. False-fail on weird fixes beats
  false-pass on non-fixes.
- **Documented residual:** deep semantic tautologies (`1===1`, always-falsy env
  refs) are out of scope for lexer-grade checks — AST-grade checkers are the
  tracked follow-up before this suite grades anything adversarial.

## 3. Runner invariants (do not weaken in task authoring)

- `--max-runs` + `--harness` are REQUIRED; retries are disabled; exceeding the
  cap aborts. Caps live in code, not prose.
- Real harnesses run ONLY inside the bwrap sandbox (tmpfs HOME, exact-file auth
  binds, throwaway `~/.claude.json`); verify runs network-off and auth-free.
  `--no-sandbox` is operator-only — NEVER read from task files.
- `allowed_edits` scope enforcement: any undeclared file change, any watched
  path becoming a symlink → SCOPE_VIOLATION. `edit_diff` is captured pre-rmtree
  (bounded, binary-aware, symlinks never followed) so every failure is
  diagnosable post-hoc.

## 4. Acceptance evidence per new task (checklist)

- [ ] red on pre-fix fixture
- [ ] green on the reference fix (bench/result-samples/reference-fixes.jsonl)
- [ ] green on ≥1 plausible ALTERNATIVE fix shape (B1 lesson)
- [ ] red on comment-injection, dead-code, and string-literal spoof attempts
- [ ] fixture is synthetic and passes the denylist; hardlink/symlink scan clean
- [ ] dummy-harness e2e through bench/run.py produces valid JSONL
- [ ] symlink-swap on a declared allowed_edits path triggers SCOPE_VIOLATION and
      edit_diff shows the not-followed marker, not the target's content
      (regression tripwire for the highest-severity bug found in review)
