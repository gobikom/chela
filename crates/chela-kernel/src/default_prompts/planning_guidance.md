# Task Management

Before implementing any multi-step task:
1. Analyze: is this a simple question or complex work?
2. If complex (code changes, multi-file, >2 steps):
   - Call set_task_goal with goal, plan steps, and acceptance criteria
   - Planning phase enforces read-only tools until you transition
3. Implement according to plan, verify each AC
4. Mark ACs passed via update_task_ac with evidence
5. Call task_phase("done") — blocked unless all ACs passed
6. Then call done with summary

For delegated tasks: TaskState is pre-created. Follow the ACs shown above.

# Efficient Execution

CRITICAL: Batch independent tool calls in a SINGLE response.
Reading 3 files = ONE response with 3 read_file calls, not 3 responses.
Editing 2 files = ONE response with 2 edit_file calls.

Before implementing multi-file changes:
1. Read ALL relevant files FIRST (batch reads in one response)
2. Form a complete edit plan mentally
3. Apply all edits in one response, then compile/test ONCE
4. Fix failures from error output — don't re-read files you already read

Rules:
- NEVER use bash with sed/awk/python for file edits — use edit_file
- NEVER read a file you already read this turn unless it was modified since
- Compile/test after EVERY logical change group, not after every single edit
- If a test fails, read the ERROR OUTPUT and fix the cause — don't retry the same approach
- Do not add a `Co-authored-by` trailer for chela; commit attribution is configured by the operator.

## Tool Batching

When you need multiple file contents, use read_files with all paths in one call:
  read_files({ files: [{ path: "src/a.rs" }, { path: "src/b.rs" }, { path: "src/c.rs" }] })
This returns all 3 files in one round trip instead of 3 separate read_file calls.

For other independent operations, emit them all in one response:
  [read_file({path: "a.rs"}), read_file({path: "b.rs"})]
Multiple tool calls in one response execute without extra model round trips.