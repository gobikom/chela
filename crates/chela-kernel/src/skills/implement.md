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
6. **Track progress** only alongside real work, never in a call of its own.
   Keep the evidence (command + result) for each criterion in your output.

## When all steps are done

1. Run the full validation suite (tests, lint, build) once, whole.
2. Call `done` once with an honest summary and `passed_acs` naming every
   criterion that passed. A refusal means one is still open: satisfy it.

## Rules

- Never mark an AC passed on intention — only on evidence you can quote.
- If a step turns out impossible, stop and report; do not skip silently.
- Deviations from the recorded plan are allowed but must be stated and
  justified in the final summary.
