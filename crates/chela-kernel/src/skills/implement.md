# implement — built-in execution skill

Execute a planned task step by step, verifying as you go.

## Preconditions

A goal must already be set (`set_task_goal`) and the phase moved to
`"executing"`. If no goal exists, run the `plan` skill first.

## Steps

For each step of the recorded plan, in order:

1. **Announce the step** in your output (one line: which plan step you are on).
2. **Read before writing.** Open the file(s) the step touches. Never edit a
   file you have not read in this session.
3. **Make the change.** Keep edits tightly scoped to the step — no drive-by
   refactors, no speculative abstractions.
4. **Validate immediately.** Run the project's check for what you touched:
   - code changed → type-check/build + the focused tests for that area
   - config changed → parse/lint check
   - docs changed → build the docs if the project has a docs build
5. **On failure: fix before advancing.** A broken intermediate state makes
   every later step harder to debug. Fix, re-run, only then continue.
6. **Mark progress.** As each acceptance criterion becomes verifiably true,
   call `update_task_ac` with its `id` and `"passed"` — with the evidence
   (command + result) in your output, not just the claim.

## When all steps are done

1. Run the full validation suite (tests, lint, build) once, whole.
2. Move phase: `task_phase` → `"verifying"`; confirm everything, then
   `task_phase` → `"done"`. The done gate will refuse if any acceptance
   criterion is still pending — that refusal is correct: go satisfy or
   explicitly fail the criterion.
3. Call `done` with an honest summary: what changed, what passed, what did
   not.

## Rules

- Never mark an AC passed on intention — only on evidence you can quote.
- If a step turns out impossible, stop and report; do not skip silently.
- Deviations from the recorded plan are allowed but must be stated and
  justified in the final summary.
