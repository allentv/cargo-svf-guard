# AGENTS.md — working agreement for AI coding agents

Reference for agents contributing to `cargo-svf-guard`. Read this before
editing; it captures decisions and upstream facts that are not obvious from
the code alone.

## What this repo is

A deterministic static-analysis bridge: it extracts LLVM bitcode from Cargo
crates, runs UNSW's SVF (`saber`, `wpa`/`ae`) and RUPTA inside a pinned
container, and translates findings into rustc-style JSON diagnostics
(`DiagnosticReport`) exposed via a CLI (`cargo-svf-guard check|bench|mcp`).
Verification is 100% deterministic — never introduce LLM-judged grading.

## Commands

```sh
cargo test --workspace            # the check every change must pass
cargo run -p svf-guard-cli -- check --manifest-path <crate>/Cargo.toml [--backend saber|wpa|rupta] [--format json|human]
cargo clippy --workspace -- -D warnings

docker build -t cargo-svf-guard . # hermetic toolchain (SVF + LLVM + RUPTA + Rust)
docker run --rm -v "$PWD":/work -w /work cargo-svf-guard check --manifest-path /work/path/Cargo.toml
```

Exit codes: `0` = no diagnostics, `1` = at least one error diagnostic,
`2` = infrastructure failure (missing tool, timeout, broken IR).

## Workspace layout

| Crate | Role |
|---|---|
| `crates/svf-guard-core` | Versioned schemas (`DiagnosticReport`, `SourceSpan`, `ValueFlowStep`, `SvfDiagnostic`), `AnalyzerBackend` trait, rule-ID registry, `CoreError`. The wire contract — additive changes only. |
| `crates/cargo-ir-extract` | `cargo build --emit=llvm-bc` into a private target dir, artifact→`.bc` discovery, `llvm-link` merge, allocator **rename pass**, `target/svf-cache/<key>/` caching. |
| `crates/svf-runner` | Subprocess runner: fixed argv per backend, `LC_ALL=C`/`TZ=UTC`, hard timeouts, one SABER checker per invocation. |
| `crates/diag-translator` | Parses SVF terminal output + `!DILocation` fragments → spans, value-flow traces, structural constraints. |
| `crates/svf-guard-cli` | Binary `cargo-svf-guard`: `check`, `bench`, `mcp`; `backends.rs` holds the three `AnalyzerBackend` impls. |
| `benchmarks/cases/` | 12 standalone crates (own `[workspace]` tables); `benchmarks/eval_harness/` runs the 3-condition comparison. |

## Non-negotiable invariants

1. **`#![forbid(unsafe_code)]` in all five workspace crates** (enforced via
   `[workspace.lints.rust]`). Benchmark cases are exempt *by design* — they
   exist to contain unsafe bugs.
2. **One SABER checker per invocation.** Upstream `saber.cpp` dispatches
   `-leak`/`-dfree`/`-fileck` in an if/else chain; combining flags runs only
   the first. `run_saber` performs three separate runs.
3. **The rename pass is load-bearing.** SABER classifies alloc/free sites
   by *exact callee name* (`SaberCheckerAPI` map: `malloc`, `free`, …).
   Rust symbols are rewritten to those names at the `.ll` level by
   `cargo-ir-extract::apply_rename_rules`. Verified real-world shapes on
   rustc 1.98.1: the allocator ABI reaches bitcode as **v0-mangled `__rustc`
   shim-crate symbols** (`_RNvCs<id>_7___rustc12___rust_alloc`,
   `…14___rust_dealloc`, `…19___rust_alloc_zeroed`, plus `___rdl_*` hooks),
   alongside v0 `…5alloc5alloc5alloc` paths, legacy `_ZN…17h…` names, and
   bare `__rust_*` forms. Any of these going unmatched makes SABER report
   *nothing at all* (no classified sources/sinks) — the silent-failure mode
   the rename tests guard against.
   SVF's extapi merge keeps application-side declarations (matching by name
   with annotations), so signatures don't have to match. Removing or
   weakening this silently disables all leak/double-free detection — its
   tests are the guardrail.
4. **Span policy: in-crate only, SABER-class exception.** Findings whose
   locations all resolve outside the analyzed crate (`library/…`,
   `/rustc/…`, absolute sysroot paths, `..` escapes) are dropped — except
   SABER source-sink rules (`UAF/LEAK/DBL-FREE/FILE`), which are never
   filtered: they are kept with `primary_span: null` instead (a true leak
   whose only printed location is the inlined std allocator frame is
   still the crate's bug; the MCP box-leak fixture is exactly that shape).
   AE rules keep the strict drop — this is what keeps the negative
   controls (`case_11`, `case_12`) at zero diagnostics. Precision over
   recall: never "fix" a negative-control failure by loosening this filter
   without evidence the finding is genuinely in-crate.
5. **Timeouts are errors, never partial passes** (`CoreError::Timeout`).
   A missing binary is `ToolMissing`, not an empty report.
6. **Cache correctness**: key = sha256(`Cargo.lock` ‖ `Cargo.toml` ‖ every
   local package's `.rs` sources ‖ `rustc -vV` ‖ extraction flags); when
   `target/svf-cache/<key>/merged.svf.bc` + `merged.ll` + `link-manifest.json`
   exist the whole pipeline is skipped (no cargo build, no relink). On a miss
   the build reuses the STABLE `target/svf-cache/cargo-target/` — deliberately
   outside the key so source edits keep incremental dependency builds (cargo's
   fingerprints own recompilation). The private target dir also prevents flag
   thrash against the user's own builds.
7. **Deterministic output**: sorted inputs (`llvm-link` order), fixed argv,
   no timestamps in reports (`elapsed_ms` is the only measured value), no
   locale-dependent parsing.

## Upstream facts (verified against pinned commits)

- **SVF** `631f4d1352482bfc8f038351f0be3e32ed29f151`: `./build.sh` downloads
  prebuilt **LLVM 22.1.0** + **Z3 4.15.4**; tools land in
  `Release-build/bin/{saber,wpa,ae}`; extapi at
  `Release-build/lib/extapi.bc` (resolved via `SVF_DIR` or the compile-time
  build dir).
- rustc **1.98.1** bundles **LLVM 22.1.8** → bitcode-compatible with SVF's
  LLVM 22.1. Rust default mangling is **v0**.
- **Bug-detector ownership**: leak/double-free/file ⇒ `saber`;
  null-deref/buffer-overflow ⇒ `ae -null-deref -overflow` (despite the flag
  living near WPA); `wpa -ander` itself is points-to only. `run_wpa` runs
  the whole suite (`WpaSuite`).
- SVF prints findings immediately from `SVFBugReport::addSaberBug` to
  stderr as `NeverFree|PartialLeak|Double Free|FileNeverClose|…` with
  embedded `{ "ln": n, "cl": n, "fl": "file" }` location fragments — that
  is the parsing contract in `diag-translator`.
- **RUPTA** `b19f187e9cbe37b5afb1103d88b663253e1f0a03`
  (`rustanlys/rupta`): MIR-based, needs pinned `nightly-2024-02-03` with
  `rust-src`/`rustc-dev`; binaries `cargo-pta`/`pta`; no bug checkers — its
  backend verifies the crate analyzes cleanly and dumps points-to/call
  graph, it does *not* emit bug diagnostics.

## Testing conventions

- Unit tests live inline (`#[cfg(test)] mod tests`) in each module; cross-
  crate end-to-end tests go in `crates/*/tests/`.
- Host-deterministic by construction: integration tests stub the LLVM tools
  with shell scripts (`extraction.rs`); the real LLVM/SVF path is covered
  by the Docker E2E runs (`case_01` flagged, `case_11` clean).
- New parser code needs a fixture test with output copied from the real
  tool (re-capture after upgrading SVF — terminal format is upstream's).
- Before yielding any change: `cargo test --workspace` must be green.

## Debugging & diagnosis (earned the hard way)

- **Silent analysis (0 findings where one is expected)** — inspect the
  cached module: every `check` run leaves
  `target/svf-cache/<key>/{merged.ll, merged.raw.bc, merged.svf.bc}` +
  `link-manifest.json`. Checklist: (1) `grep '@malloc\|@free\|@calloc' merged.ll`
  — are the allocator call sites present *and renamed*? (2) diff against a
  known-good case (case_01); (3) run the raw tool in the container and read
  its stderr verbatim: `docker run --rm --entrypoint sh cargo-svf-guard:e2e
  -c 'saber -leak <merged.svf.bc>'` — findings print to stderr as
  `NeverFree|PartialLeak|Double Free|FileNeverClose|…` blocks.
  Unmatched renames = the silent-failure mode; add the observed symbol to
  `rename.rs` tests.
- **Analyzer crash (assertion/abort)** — binary-search the rename: run the
  same checker on `merged.raw.bc` (pre-rename). Crash only post-rename ⇒
  our rewrite (declaration collapse, arity); crash both ⇒ the module
  itself. Exit code surfaces as `❌ error (tool: …)` in bench cells.
- **SABER prints duplicate identical blocks** for one source (several
  slices render the same); the parser deduplicates exact `Eq` matches —
  don't "fix" a reappeared duplicate by weakening dedup.
- **`ae` requires an entry**: default `-ae-fun-entry=main` aborts on
  library crates (`main/svf.main not found`); the pinned commit's OptionMap
  offers `-ae-fun-entry=no-main` = "analyze from every no-external-caller
  SCC" — the correct mode for libs; wired into `run_wpa`'s AE invocation.
- **Bench analyzer timeouts** — `ae` on case_11 has a **13.3 s solo floor**
  on an idle 18-core box (case_12: 3.1 s), so the original 15 s per-backend
  ceiling is unsatisfiable; the suite uses 30 s. Two structural mitigations
  keep analyzers near solo speed: the sweep is two-phase (all cargo
  check/clippy first, all analysis second) and phase B runs on a bounded
  pool of `max(2, cores/3)` — queued cases wait *before* their subprocess
  timers start, so queueing never eats the budget. 12-way analyzer
  concurrency inflates `ae` by up to ~95 %; symptoms: a control case cell
  reading `timed out after Ns`, worst-case cases drifting to the ceiling.
- **`ae` widening knobs** — the flag is `-widen-delay` (see `ae -help`);
  `-widening-delay` is rejected with `Unknown option`. `-widen-delay=2` was
  measured and REJECTED: case_11 13.8 → 11.5 s but case_08 20.4 → 30.7 s —
  over the ceiling. Don't re-add it without re-measuring BOTH slow cases.
- **Origin suppression (why controls are clean)** — `diag-translator/
  origin.rs` classifies `!DILocation` sites from `merged.ll` + crate source
  and drops only AE-origin `SVF-NULL-DEREF-005`/`SVF-BUF-007` findings with
  provably non-null provenance; SABER findings are never filtered and
  unclassifiable sites always report. If a control regresses, diff the
  finding's span against the four rules in `origin.rs` — do NOT loosen the
  span policy in `check.rs`.
- **Host vs container**: hosts have no LLVM/SVF by design — all real-tool
  verification runs through the image; host tests stub LLVM tools with
  shell scripts (`extraction.rs`). Image layout quirk: `benchmarks/` lands
  at `/benchmarks` (the `COPY` runs before `WORKDIR /work`), which is why
  `mise run e2e` uses the absolute `--cases-dir /benchmarks/cases`;
  workspace sources for the gated MCP test live at `/src/guard`.
- **Result rendering contract**: bench tables must stay byte-stable (no
  timestamps/durations anywhere); parallel execution aggregates sorted by
  case name before render.

## Benchmark contract

`benchmarks/cases/case_01`…`case_10` contain subtle memory/aliasing bugs
that must be flagged (`cargo-svf-guard` exits 1) while `cargo check` and
`cargo clippy -- -D warnings` pass with **zero warnings** on all 12 cases;
`case_11`/`case_12` are negative controls that must produce **zero
diagnostics**. `cargo-svf-guard bench` writes the comparison table
(README.md keeps a generated copy). Cases are standalone crates (empty
`[workspace]` table), std-only dependencies, no network needed.
