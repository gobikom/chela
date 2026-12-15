# Bench result samples

Synthetic test input, kept apart from `bench/results/` (where `bench/run.py` writes campaign output;
nothing there is committed).

- `reference-fixes.jsonl` — one hand-written fix per task, as an `edit_diff` against the synthetic
  fixture. `test_synthetic_fixtures.py` checks that the unfixed fixture fails and the fixed one passes
  each task's verifier.
- `campaigns/*.jsonl` — one file per earlier campaign file, for `report.py`'s load/render regression
  test in `test_run.py`. Each keeps that file's record shapes (the same keys, so every legacy record
  format stays covered) and the field pattern the fairness checks read (booleans, exit codes, caps,
  harness and model names, which hashes are equal), with synthetic content: hashes are re-mapped,
  timings, token counts and costs are generated, diffs are two-line placeholders on a live fixture's
  file, and paths are renamed. Every task id is a live task. Records of retired tasks were given a
  live task id the file did not already use; where a file already used all nine live ids, they were
  dropped, so those files hold fewer records than the campaigns they stand for.
