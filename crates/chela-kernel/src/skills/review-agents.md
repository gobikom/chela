# review-agents — built-in multi-perspective review skill

Review recent changes from three independent perspectives.

## Inputs you must gather first

- The diff to review (`git diff <base>...HEAD` or the PR diff).
- The stated goal / acceptance criteria, if a task is active.

## The three reviewers

Run all three passes over the SAME diff. Each has one question:

### 1. Code reviewer — "is it correct?"
- Logic errors, off-by-one, inverted conditions, unhandled paths
- API misuse, wrong types, panics where errors belong
- Missing tests for the behaviour the diff claims to add
- Does the code actually do what its names/comments claim?

### 2. Security reviewer — "can it be abused?"
- Injection (command, SQL, path traversal, XSS) in any new input path
- Trust boundary crossings: model-controlled vs operator-controlled values
  conflated
- Secrets in logs, error messages, or test fixtures
- Filesystem/network operations on unvalidated paths or URLs

### 3. Silent-failure hunter — "what lies quietly broken?"
- Errors swallowed (`let _ =`, `.ok()`, empty catch) on paths that matter
- Claims in comments/docs the code does not enforce
- Partial writes / partial state on failure paths
- Anything that makes a future failure harder to diagnose

## Parallel vs fallback mode

**Preferred — parallel:** if a sub-agent/Task tool is available, spawn the
three reviewers as parallel agents, one perspective each, then merge their
findings into a single deduplicated list.

**Fallback — single session:** if no sub-agent tool is available, run the
three passes sequentially yourself, explicitly switching hats between passes
and re-reading the diff at the start of each pass. The fallback is slower and
more prone to perspective bleed — say in the report which mode ran.

## Output format

One list, each finding:

```
[severity: critical|high|medium|suggestion] [file:line] description
```

Severity: `critical` = exploitable or breaks core behaviour; `high` = wrong
behaviour in a realistic path; `medium` = fragile/unclear but functioning;
`suggestion` = style/readability. End with the counts per severity and the
verdict line: `REVIEW VERDICT: <n> issues (<c> critical, <h> high, ...)`.
Zero issues is a valid verdict — but only after all three passes ran.
