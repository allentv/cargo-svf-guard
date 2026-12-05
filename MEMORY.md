# MEMORY.md — project state snapshot

State file for humans and AI agents picking this repo up. Durable
invariants and debug recipes live in [`AGENTS.md`](AGENTS.md); this file
is regenerated at milestones. Last updated: **2026-12-06**.

## Status

| Milestone | State |
| --- | --- |
| Phase 1 — workspace & schemas | ✅ done |
| Phase 2 — IR extractor & span mapper | ✅ done |
| Phase 3 — Docker + SVF integration (E2E: case_01 flagged, case_11 clean) | ✅ done |
| Phase 4 — 12 cases + bench gate (flag 01–10, clean 11–12) | 🔄 in progress |
| Phase 5 — MCP + docs | 🔄 MCP implemented + protocol-tested; Docker-gated test & README pending |

- Tests: `cargo test --workspace` green (81+), `cargo clippy --workspace
  --all-targets -- -D warnings` clean.
- Public repo: https://github.com/allentv/cargo-svf-guard (MIT, `main`).

## Latest benchmark run (inside `cargo-svf-guard:e2e`)

`cargo check` **12/12 pass** · `cargo clippy -- -D warnings` **12/12 pass**
· cargo-svf-guard detection:

| Cases | Result |
| --- | --- |
| case_01 (leak), case_09 (double-free) | ✅ flagged via SABER |
| case_11, case_12 (negative controls) | ✅ clean |
| case_02, case_04, case_05 | ❌ SABER silent — diagnosis in flight |
| case_08 | ❌ SABER assert crash (`obj sym not found`) — pre-rename bisect pending |
| case_03, case_06, case_07, case_10 | ⏳ blocked on AE `-ae-fun-entry=no-main` rerun (wired, syntax to confirm) |

## Open items

1. Apply `CaseDiagnosis` findings (agent running) for case_02/04/05/08;
   confirm AE flag syntax; re-run `mise run e2e` → target 12/12
   expectations.
2. Run the Docker-gated MCP test (`mise run e2e` step 3).
3. README with architecture diagram + generated benchmark table.
4. Regenerate this file at the next milestone.

## How to verify everything

```sh
mise run test     # workspace tests
mise run lint     # clippy -D warnings
mise run e2e      # image build + 12-case bench gate + gated MCP test
```

Generated `results.md` is gitignored; the benchmark table shown in
README.md is copied from it (no volatile values — byte-stable).
