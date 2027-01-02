# plan — built-in planning skill

Analyze a task and set a tracked goal before touching any code.

## When to use

Use this BEFORE implementing whenever the task involves code changes, more
than two steps, or multiple files. For a simple question or one-shot command,
skip planning and just answer (Tier 3: no gate, no tracking needed).

## Steps

1. **Understand the request.** Restate the goal in one sentence. If anything
   is ambiguous, list the ambiguity and your chosen interpretation.
2. **Read the relevant code first.** Locate the files this task touches. Read
   them before proposing changes. Do not guess at APIs.
3. **Draft a plan.** Ordered steps, each one concrete and verifiable
   ("add function X to module Y"), not vague ("improve error handling").
4. **Define acceptance criteria.** Each criterion must be checkable — a test
   that passes, a command that exits 0, a file that exists. 1–7 criteria is
   the useful range; more means the task should be split.
5. **Call `set_task_goal`** with:
   - `goal`: the one-sentence restatement
   - `plan`: your ordered steps
   - `acceptance_criteria`: array of `{ "id": "ac1-short-name",
     "description": "checkable statement" }`
6. **Start executing** with `task_phase` → `"executing"` in the same response
   as the first edit.

## Rules

- Planning phase is read-only: file-editing tools are denied until you
  transition to executing. That is the harness enforcing your own plan
  against you.
- One goal at a time. Finish (or explicitly fail) the current goal before
  setting a new one.
- If mid-task you discover the plan is wrong, update the goal — do not
  silently drift from the recorded plan.
