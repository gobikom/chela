# review-fix — built-in fix-loop skill

Fix review findings, then re-review, until zero issues remain.

## Input

A review report listing findings with severities. Work strictly by severity:
`critical` → `high` → `medium` → `suggestion`.

## Loop

1. **Take the highest-severity unfixed finding.**
2. **Reproduce it.** Read the cited file/line yourself. If you cannot see the
   issue after honest reading, mark the finding `disputed` with your reasoning
   and move on — do not "fix" what you do not understand.
3. **Fix it** with the smallest change that removes the issue. If the finding
   reveals a design problem, fix the immediate instance now and note the
   structural follow-up separately.
4. **Add or update a test** that fails without the fix. A fix with no test is
   a claim, not a fix.
5. **Validate:** run the focused tests for the touched area.
6. **Repeat** until the list is exhausted.

## After the list is exhausted

1. Run the FULL validation suite (tests, lint, build).
2. **Re-review the fix diff** — same perspectives as the original review
   (correctness / abuse / silent failure). Fixes introduce bugs too; the loop
   exists because first fixes often do.
3. If the re-review finds new issues, they join the list and the loop
   continues.
4. Stop when a re-review reports **0 issues across all severities**. Record
   the round count and the final verdict.

## Rules

- Max 5 rounds. If issues remain after round 5, STOP: report what is left,
  with file:line, and escalate to the caller. Do not keep patching.
- Never lower a severity to make a list disappear — disputing a finding with
  reasoning is honest; relabelling it is not.
- Skipped/disputed findings are NOT resolved. They must appear in the final
  report so the caller can decide.
- One commit per round of fixes when the project uses commits, so each
  re-review has a clean delta.
