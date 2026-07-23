# Vendor Manifest

Governance: design doc §11.1 (vendor-pin, R3 APPROVED; นุด confirmed 2026-07-24).
No code copied in Phase 0 — pins recorded below; per-file mapping populated in v0.

| Source | Repo | Pinned SHA | License | Copied files |
|---|---|---|---|---|
| claw-code | instructkr claw-code (local: ~/repos/agents/claw-code) | `f77886a712461a464bec546c0edf9ef46821d146` | MIT/Apache-2.0 | none yet (v0: tool loop skeleton) |
| thclaws | thClaws/thClaws (local: ~/repos/agents/thclaws) | `d18302216022bb0dbf3af18a8f99d337be0b4f40` | MIT OR Apache-2.0 | none yet (v0: providers/auth, compaction, confine, hooks) |

Rules: copied crates are renamed `chela-*` immediately; every local modification is
logged in PATCHES.md; monthly upstream-diff review (logged even when nothing is taken).
