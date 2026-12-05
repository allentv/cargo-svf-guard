# MEMORY.md — project state snapshot

State file for humans and AI agents picking this repo up. Durable
invariants and debug recipes live in [`AGENTS.md`](AGENTS.md); this file
is regenerated at milestones. Last updated: **2026-12-06 (v1 milestone:
all phases green; OpenSpec scaffold)**.

## Status

| Milestone | State |
| --- | --- |
| Phase 1 — workspace & schemas | ✅ done |
| Phase 2 — IR extractor & span mapper | ✅ done |
| Phase 3 — Docker + SVF integration | ✅ done |
| Phase 4 — 12 cases + bench gate (flag 01–10, clean 11–12) | ✅ done — **12/12** |
| Phase 5 — MCP + docs | ✅ done — gated MCP test passes in-image |

- Verification: `cargo test --workspace` green (14 test binaries),
  `cargo clippy --workspace --all-targets -- -D warnings` clean,
  `mise run e2e` exit 0 (image build + 12-case bench gate + Docker-gated
  MCP box-leak test).
- Public repo: https://github.com/allentv/cargo-svf-guard (MIT, `main`).

## Latest benchmark run (in-image, byte-stable)

`cargo check` **12/12** · `cargo clippy -- -D warnings` **12/12** ·
cargo-svf-guard **Expectations held: 12/12** — cases 01–10 flagged with
the rule ids in the README "Expected detectors by case" table; both
negative controls report **0 diagnostics on both backends**. Whole
sweep: ~26–32 s wall (two-phase parallel bench, 30 s per-backend
ceiling, bounded analysis pool). The full table lives in README.md and
is copied from the generated, gitignored `results.md`.

## Architecture state

- Backends: `saber` (-leak/-dfree/-fileck, one invocation each), `wpa`
  suite (`wpa -ander` + `ae -ae-fun-entry=no-main -overflow -null-deref`),
  `rupta` (MIR call-graph/points-to; runs in-image with a v3 lockfile —
  see AGENTS.md for the `generate-lockfile` workaround).
- AE false positives: `diag-translator/origin.rs` suppresses
  `SVF-NULL-DEREF-005`/`SVF-BUF-007` only, by IR-origin provenance;
  SABER findings are never filtered (spanless ones keep
  `primary_span: null`).
- Extraction cache: key hashes lock + manifest + local sources +
  toolchain + flags; `<key>/merged.svf.bc` short-circuits the whole
  pipeline; `svf-cache/cargo-target/` is stable across source edits.
- Reproducer: `reproducers/svf_getObjectNode_thread_closure/` — the
  case_08 assertion was our rename arity collapse, not upstream SVF.

## OpenSpec workflow (scaffolded 2026-12-06, `e4e309b`)

- `openspec/config.yaml` holds project context + artifact rules; both are
  injected into every artifact instruction. Health check after any edit:
  `openspec context --json` must exit 0 with **no warnings** — quote rule
  strings containing `: `, otherwise YAML parses them as mappings and the
  CLI silently ignores the rules.
- Policy: OpenSpec is for **new capabilities only** — no prose backfill
  for shipped v1; main specs bootstrap via `openspec archive` + sync on
  the first real change. Machine contracts (schemas, bench gate,
  `AGENTS.md`) stay authoritative.
- Verified end-to-end by dry run: `new change` → proposal → specs/design →
  tasks → `validate` (plain and `--strict`) → `instructions apply`, all
  exit 0 with dependency ordering enforced; change dir removed afterward,
  tree clean. Next real change: `openspec new change "<name>"`.

## Open items (v1 follow-ups, none blocking)

1. `SVF-ALIAS-006` MIR points-to rule not shipped — `cargo-pta
   --dump-pts` is structurally empty for `case_03`'s shape; 03/07 are
   covered by retained AE findings (README-documented).
2. Future detector candidates from research: SVF `MTA` (thread/race —
   fits case_08-class `Send`/`Sync` bugs) and `DDA`.
3. RUPTA requires pre-generating v3 lockfiles for the pinned
   `nightly-2024-02-03` cargo (README-documented).

## How to verify everything

```sh
mise run test     # workspace tests
mise run lint     # clippy -D warnings
mise run e2e      # image build + 12-case bench gate + gated MCP test
```

Generated `results.md` is gitignored; the benchmark table in README.md
is copied from it (no volatile values — byte-stable).
