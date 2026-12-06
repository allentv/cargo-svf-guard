# cargo-svf-guard

**Deterministic static-analysis diagnostics for Rust — UNSW's [SVF] value-flow
analyzers and [RUPTA] behind a rustc-style JSON contract, exposed as a CLI and
as an MCP tool server for AI coding agents.**

`cargo check` and `cargo clippy` accept subtle unsafe bugs that only show up as
value-flow violations: double reconstruction of `Box::into_raw`, leaks on `?`
error paths, `Vec::set_len` out-of-bounds, double frees across `Drop` and
helpers. cargo-svf-guard runs whole-program pointer/value-flow analysis over
LLVM bitcode and reports each finding as a structured `DiagnosticReport` —
exact source spans, a value-flow trace, and a structural constraint an agent
can act on. **No LLM in the loop: exit codes and parsed diagnostics are the
only oracles.**

## Quickstart (one command, hermetic)

```sh
docker build -t cargo-svf-guard .
docker run --rm -v "$PWD":/work cargo-svf-guard \
    check --manifest-path /work/Cargo.toml --format human
```

Everything the analysis needs — SVF (+ its pinned LLVM 22.1.0 / Z3 4.15.4),
RUPTA, rustc 1.98.1, clippy — lives in the image; the host needs only Docker.

```sh
# JSON for agents (default format)
docker run --rm -v "$PWD":/work cargo-svf-guard \
    check --manifest-path /work/Cargo.toml | jq .

# exit codes: 0 = no diagnostics · 1 = error diagnostics found · 2 = infra failure
```

## How it works

Four stages — extract, rename, analyze, translate — each cached and
reproducible. The diagram shows the data flow; the notes below say what
each stage does and why.

```mermaid
flowchart LR
    subgraph extract ["cargo-ir-extract (cached)"]
        A["cargo build<br/>-C debuginfo=2 -C opt-level=0<br/>--emit=llvm-bc"] --> B["locate .bc via<br/>cargo JSON artifacts"]
        B --> C["llvm-link<br/>crate + local deps"]
        C --> D["rename pass: allocator ABI<br/>→ malloc / free / calloc …"]
        D --> E["target/svf-cache/&lt;key&gt;/merged.svf.bc"]
    end
    subgraph backends ["AnalyzerBackend impls"]
        S["saber -leak / -dfree / -fileck"]
        W["wpa -ander<br/>ae -ae-fun-entry=no-main<br/>-overflow -null-deref"]
        R["cargo-pta (MIR)"]
    end
    subgraph translate ["diag-translator"]
        T["SVF stderr blocks + !DILocation<br/>→ spans, traces, constraints"]
    end
    E --> S
    E --> W
    A -.-> R
    S --> T
    W --> T
    T --> F["DiagnosticReport (JSON)<br/>check · bench · mcp"]
```

1. **Extract** — the crate (plus workspace and path dependencies) is rebuilt
   with full debug info into a private directory under `target/svf-cache/`.
   Whether anything needs to run at all is decided by a fingerprint of
   `Cargo.toml`, `Cargo.lock`, every local `.rs` source, `rustc -vV`, and the
   extraction flags: if that fingerprint's directory already holds
   `merged.svf.bc`, the whole pipeline is skipped — no cargo build, no
   relink. On a miss, the build reuses a stable target directory, so an
   edited `src/lib.rs` costs one incremental compile plus a seconds-fast
   relink. `std`/`core`/`alloc` are never linked in; they stay external
   calls that [SVF] answers from its built-in allocator summaries.
2. **Rename** — SABER classifies allocation sites by *exact callee name*,
   and Rust's allocator ABI reaches bitcode as mangled symbols SABER has
   never heard of:

   ```llvm
   ; before — what rustc 1.98 actually emits
   %5 = call ptr @_RNvCs1njKG4L9aB3_7___rustc12___rust_alloc(i64 %s, i64 %a)
   ; after — the name SABER's table knows
   %5 = call ptr @malloc(i64 %s, i64 %a)
   ```

   A deterministic `.ll` rewrite performs this mapping — covering v0
   `__rustc` shims, `alloc::alloc::*`, legacy manglings, and `__rdl_*`
   hooks — while preserving each function's arity, so leak and double-free
   slicing works on real Rust modules. Without it, SABER reports *nothing
   at all* (silently, not an error); its fixtures are the guardrail.
3. **Analyze** — one trait, three interchangeable backends:
   - `saber` — leak, double-free, and file-descriptor checkers. SVF's
     binary honors only the first checker flag you pass, so each checker
     runs as its own invocation.
   - `wpa` / `ae` — Andersen points-to plus the null-deref and
     buffer-overflow detectors, run in `no-main` entry mode so library
     crates (no `main`) analyze cleanly.
   - `rupta` — [RUPTA]'s MIR-level pointer analysis.
4. **Translate** — [SVF]'s terminal findings plus their embedded
   `!DILocation` fragments become `SourceSpan`s (`src/lib.rs:line:col`),
   value-flow traces, and per-rule structural constraints. Findings that
   only point into `std`/sysroot sources are dropped — except SABER's
   source-sink rules, which are kept without a span rather than discarded,
   and anything the filter cannot classify, which is always kept. That
   conservative split is what keeps both negative controls at zero
   diagnostics on every run ([Benchmark](#benchmark)).

## Design notes & motivation

Why the tool exists, and the integration decisions that shaped it — the
short version for anyone evaluating cargo-svf-guard for their own workflow.

### Why developer-tooling guardrails instead of better prompts?

AI coding agents routinely treat prompt instructions ("never alias mutable
raw pointers", "always free allocations on `?` error paths") as soft
suggestions competing with surrounding context. In `unsafe` Rust, `rustc`
and `clippy` validate borrow-checking and local lints, yet happily compile
temporal memory bugs that span function boundaries. This passes
`cargo clippy -- -D warnings` today (from
`benchmarks/cases/case_01_raw_ptr_uaf`, comments abridged):

```rust
pub fn read_double_reconstructed(flag: bool) -> i32 {
    let boxed = Box::new(41_i32);
    let raw = Box::into_raw(boxed);
    if flag {
        drop(unsafe { Box::from_raw(raw) }); // free #1
    }
    let reclaimed = unsafe { Box::from_raw(raw) }; // free #2
    *reclaimed // flag == true ⇒ use-after-free
}
```

cargo-svf-guard reports it as `SVF-LEAK-002` (plus `SVF-NULL-DEREF-005`)
with the exact span and a value-flow trace — see the
[diagnostic contract](#diagnostic-contract-schema-v100). The evidence
scales: all 12 example programs pass `cargo check` and clippy, all 10
seeded-bug programs are flagged, and both known-safe controls report zero
diagnostics ([Benchmark](#benchmark)). Because the whole contract is exit
codes plus JSON — `0` clean, `1` findings, `2` infrastructure failure — the
tool gates CI and agent loops identically, with no LLM in the judgment
path.

Rather than writing longer system prompts — or relying on an LLM to grade
its own output — `cargo-svf-guard` wraps upstream static analyzers ([SVF]
and [RUPTA]) into a **deterministic Cargo CLI and stdio MCP server**, giving
coding agents fast, `rustc`-style JSON feedback (`DiagnosticReport`) with
exact source spans and actionable fix constraints.

### Key integration & tooling decisions

- **Subprocess & bitcode boundaries over C++ FFI:** Linking directly
  against SVF's C++ headers tightly couples a Rust CLI to a specific LLVM
  RTTI build. Invoking `saber`, `wpa`/`ae`, and `cargo-pta` as isolated
  subprocesses over cached `.bc` / MIR artifacts keeps the wrapper
  `#![forbid(unsafe_code)]`, enforces hard per-backend timeouts, and makes
  upstream SVF/RUPTA upgrades a one-line Dockerfile pin bump.
- **Signature-aware allocator ABI normalization:** Rust lowers heap
  allocations into v0-mangled `__rustc` / `__rdl_*` shims that C-oriented
  value-flow checkers skip by default. A deterministic `.ll` rename pass
  maps those shims onto standard `malloc`/`free`/`calloc` symbols
  (preserving exact function arities) so `SABER` tracks real Rust heap
  lifecycles without analyzing `std` internals.
- **Crate-scoped diagnostic translation:** Raw analyzer stderr and LLVM IR
  locations are noisy for automated agent loops. `diag-translator` maps
  findings back to workspace `src/*.rs:line:col` spans and filters out
  `std` sysroot paths and `NonNull::dangling()` alignment sentinels —
  keeping safe RAII controls clean while surfacing real `unsafe` bugs.
  Suppression never guesses, though: anything the filter can't classify is
  always reported, and both safe controls are asserted at zero diagnostics
  on every change.

## CLI

```sh
cargo-svf-guard check --manifest-path <crate>/Cargo.toml \
    [--backend saber|wpa|rupta] [--format json|human] [--timeout-secs 30]

cargo-svf-guard bench --cases-dir benchmarks/cases --output results.md
# 3 conditions per case: cargo check · cargo clippy -- -D warnings ·
# full cargo-svf-guard suite; byte-stable Markdown; exit 0 iff every
# expectation holds (buggy cases flagged, `safe` cases clean).

cargo-svf-guard mcp   # stdio JSON-RPC 2.0 MCP server
```

### MCP tools

| Tool | Purpose |
| --- | --- |
| `verify_rust_crate` | Runs the pipeline on a crate path; returns the full `DiagnosticReport` as pretty JSON |
| `explain_value_flow` | Returns the step-by-step source trace + structural constraint for a `rule_id` from the most recent verification |

### Diagnostic contract (schema v1.0.0)

```jsonc
{
  "crate_name": "case_01_raw_ptr_uaf",
  "backend": "saber",
  "elapsed_ms": 107,
  "passed": false,
  "diagnostics": [{
    "rule_id": "SVF-LEAK-002",            // SVF-UAF-001 · LEAK-002 · DBL-FREE-003
    "severity": "error",                   // FILE-004 · NULL-DEREF-005 · ALIAS-006 · BUF-007
    "message": "Memory allocated here leaks: at least one path never frees it (src/lib.rs:17:8)",
    "primary_span": { "file": "src/lib.rs", "line_start": 17, "col_start": 8,
                      "line_end": 17, "col_end": 8 },
    "value_flow_trace": [{ "step_index": 0, "description": "False",
                           "span": { "file": "src/lib.rs", "line_start": 17,
                                     "col_start": 8, "line_end": 17, "col_end": 8 } }],
    "structural_constraint": "Ensure the allocation at src/lib.rs:17:8 is owned by exactly one RAII wrapper …"
  }]
}
```

## Repository layout

| Path | Role |
| --- | --- |
| `crates/svf-guard-core` | Versioned schemas, `AnalyzerBackend` trait, rule registry |
| `crates/cargo-ir-extract` | Bitcode extraction, caching, allocator-symbol rename pass |
| `crates/svf-runner` | Deterministic subprocess runs (fixed argv, pinned locale, timeouts) |
| `crates/diag-translator` | SVF output + debug info → spans / traces / constraints |
| `crates/svf-guard-cli` | `cargo-svf-guard` binary: `check`, `bench`, `mcp` |
| `benchmarks/cases/` | 12 standalone crates: 10 subtle unsafe bugs + 2 negative controls |
| `benchmarks/eval_harness/` | stdlib-only Python driver asserting the bench table vs disk |
| `AGENTS.md` | Invariants, upstream pins, debugging recipes |
| `MEMORY.md` | Project state snapshot (regenerated at milestones) |

## Verification

```sh
mise run test    # cargo test --workspace
mise run lint    # cargo clippy --workspace --all-targets -- -D warnings
mise run e2e     # image build + 12-case bench gate + Docker-gated MCP test
```

Host tests never need LLVM/SVF (LLVM tools are stubbed); all real-tool
verification runs inside the pinned image.

## Benchmark

Three conditions per case; `cargo check` and `cargo clippy -- -D warnings`
are expected to pass on **all 12** cases (that is the benchmark's premise),
while cargo-svf-guard must flag every buggy case and report the `safe`
negative controls clean. Generated byte-stably by `mise run e2e`
(`results.md`):

| Case | cargo check | cargo clippy | cargo-svf-guard |
| --- | --- | --- | --- |
| case_01_raw_ptr_uaf | ✅ pass | ✅ pass | ❌ fail (2 diagnostics: SVF-LEAK-002, SVF-NULL-DEREF-005) |
| case_02_early_return_leak | ✅ pass | ✅ pass | ❌ fail (9 diagnostics: SVF-BUF-007, SVF-LEAK-002, SVF-NULL-DEREF-005) |
| case_03_slice_alias_mut | ✅ pass | ✅ pass | ❌ fail (10 diagnostics: SVF-BUF-007, SVF-NULL-DEREF-005) |
| case_04_ffi_ownership_ambiguity | ✅ pass | ✅ pass | ❌ fail (2 diagnostics: SVF-DBL-FREE-003, SVF-LEAK-002) |
| case_05_manually_drop_double_free | ✅ pass | ✅ pass | ❌ fail (5 diagnostics: SVF-BUF-007, SVF-LEAK-002, SVF-NULL-DEREF-005) |
| case_06_uninit_read_branch | ✅ pass | ✅ pass | ❌ fail (4 diagnostics: SVF-NULL-DEREF-005) |
| case_07_arena_dangling_handle | ✅ pass | ✅ pass | ❌ fail (1 diagnostics: SVF-NULL-DEREF-005) |
| case_08_send_sync_raw_wrapper | ✅ pass | ✅ pass | ❌ fail (1 diagnostics: SVF-LEAK-002) |
| case_09_custom_drop_reentrancy | ✅ pass | ✅ pass | ❌ fail (1 diagnostics: SVF-LEAK-002) |
| case_10_vec_set_len_oob | ✅ pass | ✅ pass | ❌ fail (3 diagnostics: SVF-NULL-DEREF-005) |
| case_11_safe_control_raii | ✅ pass | ✅ pass | ✅ pass |
| case_12_safe_unsafe_encapsulation | ✅ pass | ✅ pass | ✅ pass |

**Expectations held: 12/12** — `cargo check`/`clippy` clean on all 12, all
10 buggy cases flagged, both negative controls at zero diagnostics. The
sweep runs in two phases (all cargo conditions, then all analyses on a
bounded pool) with a strict 30 s per-backend timeout; the whole 12-case
sweep completes in ~26–32 s wall, and `results.md` is byte-identical
across runs.

### Expected detectors by case

Which detector is expected to flag each case, and how it is produced:

| Case | Bug class | Expected detector | Observed rule ids |
| --- | --- | --- | --- |
| `case_01_raw_ptr_uaf` | raw-pointer use after free / leak | SABER `-leak` (out of the box); AE `-null-deref` retained | `SVF-LEAK-002`, `SVF-NULL-DEREF-005` |
| `case_02_early_return_leak` | early-return leak | SABER `-leak` (out of the box); AE `-overflow`/`-null-deref` retained | `SVF-LEAK-002`, `SVF-BUF-007`, `SVF-NULL-DEREF-005` |
| `case_03_slice_alias_mut` | two overlapping `&mut` slices + OOB write | AE `-overflow` retained (real TPs at lines 41–43); MIR-level alias rule `SVF-ALIAS-006` planned (Rupta, not yet shipped) | `SVF-BUF-007`, `SVF-NULL-DEREF-005` |
| `case_04_ffi_ownership_ambiguity` | double free across FFI boundary | SABER `-dfree`/`-leak` (out of the box) | `SVF-DBL-FREE-003`, `SVF-LEAK-002` |
| `case_05_manually_drop_double_free` | double free via `ManuallyDrop` | SABER `-leak` (out of the box); AE retained | `SVF-LEAK-002`, `SVF-BUF-007`, `SVF-NULL-DEREF-005` |
| `case_06_uninit_read_branch` | uninitialized pointer read | AE `-null-deref` retained (genuinely maybe-null value) | `SVF-NULL-DEREF-005` |
| `case_07_arena_dangling_handle` | stale handle into reallocated arena | AE `-null-deref` retained; MIR-level alias rule `SVF-ALIAS-006` planned (Rupta, not yet shipped) | `SVF-NULL-DEREF-005` |
| `case_08_send_sync_raw_wrapper` | unsound `Send`/`Sync`, racing drops | SABER `-leak` (out of the box); see the reproducer bundle below for its former assertion | `SVF-LEAK-002` |
| `case_09_custom_drop_reentrancy` | re-entrant `Drop` double free | SABER `-dfree`/`-leak` (out of the box) | `SVF-LEAK-002` |
| `case_10_vec_set_len_oob` | `Vec::set_len` past capacity | AE `-null-deref`/`-overflow` retained | `SVF-NULL-DEREF-005` |
| `case_11_safe_control_raii` | (negative control) | must be clean — AE findings suppressed by the IR-origin rules | — |
| `case_12_safe_unsafe_encapsulation` | (negative control) | must be clean — AE findings suppressed by the IR-origin rules | — |

SABER's source-sink checkers (`SVF-LEAK-002`, `SVF-DBL-FREE-003`,
`SVF-FILE-004`) are never filtered. The `SVF-NULL-DEREF-005` /
`SVF-BUF-007` findings come from SVF's abstract-execution detectors,
which cannot prove Rust's language invariants; `diag-translator`'s
IR-origin analysis suppresses only those findings whose dereference
provenance is provably non-null (reference arguments, `NonNull<T>` —
including `dangling()` alignment sentinels — and stack slots in
functions with no `unsafe`/raw-pointer operations), and conservatively
keeps every finding it cannot classify.

### Known upstream limitations

- **Former `LLVMModuleSet::getObjectNode` assertion (case_08).** Bisect
  shows the pre-rename module (`merged.raw.bc`) analyzes cleanly while
  the post-rename module asserted — the crash came from our pre-fix
  rename pass collapsing a crate-declared 1-arg `free` with the 3-arg
  dealloc shim (arity-inconsistent module input), **not** from upstream
  SVF. Fixed by the signature-aware rename (`d806b3f`); the exact
  command, assertion text and pre/post matrix live in
  [`reproducers/svf_getObjectNode_thread_closure/`](reproducers/svf_getObjectNode_thread_closure/),
  which serves as a regression fixture.
- **RUPTA lockfiles.** `cargo-pta` builds crates with the pinned
  `nightly-2024-02-03` cargo, which rejects `version = 4` lockfiles
  written by modern cargo (`lock file version 4 requires
  -Znext-lockfile-bump`). Pre-generate with
  `RUSTUP_TOOLCHAIN=nightly-2024-02-03-x86_64-unknown-linux-gnu cargo generate-lockfile`.
- **RUPTA alias rule not shipped (v1).** `cargo-pta` runs in-image and
  dumps call graphs/points-to sets, but when the analysis entry derives
  every pointer from an external reference argument (the
  `case_03_slice_alias_mut` shape — the crate performs no allocation),
  the points-to dump is structurally empty, so the `SVF-ALIAS-006`
  points-to rule cannot be exercised there. Cases 03 and 07 are
  currently covered by the retained AE findings instead.
- **Upstream course material pins SVF loosely.**
  `SVF-tools/Teaching-Software-Verification` clones `SVF-tools/SVF`
  unpinned in its Dockerfile (supply-chain caveat); we pin an exact
  SVF commit instead.

## Toolchain pins

| Component | Pin |
| --- | --- |
| SVF | commit `631f4d1352482bfc8f038351f0be3e32ed29f151` (build.sh → LLVM 22.1.0 RTTI, Z3 4.15.4) |
| RUPTA | commit `b19f187e9cbe37b5afb1103d88b663253e1f0a03` (nightly-2024-02-03 + rustc-dev) |
| Rust (host & image) | 1.98.1 (LLVM 22.1.8 — bitcode-compatible with SVF's 22.1.0), pinned in `mise.toml` |
| Base image | `ubuntu:26.04` |

Upstream cross-check: the SVF pin is `SVF-tools/SVF` master as of
2026-12-03; the RUPTA pin equals `rustanlys/rupta` HEAD, whose
`rust-toolchain.toml` requests `nightly-2024-02-03` — exactly the
toolchain our image builds it with; LLVM 22.1.0 matches the
`SVF-tools/Teaching-Software-Verification` lab default
(`env.sh`: `LLVM_VERSION:-22.1.0`).

## OpenSpec

New capability changes are planned with
[OpenSpec](https://github.com/allentv/openspec): project context and artifact
rules live in [`openspec/config.yaml`](openspec/config.yaml).

```sh
openspec new change "<name>"        # scaffold: proposal → specs → design → tasks
openspec status --change <name>     # next artifact to write
openspec list                       # open changes
```

The authoritative contracts stay machine-enforced — versioned schemas in
`schemas/`, the 12-case benchmark gate, and the invariants in `AGENTS.md`.
Prose specs bootstrap only when behavior grows (on `openspec archive` + sync);
v1 is fully specified by the executable gate, so shipped behavior is never
backfilled as prose.

## License

MIT — see [LICENSE](LICENSE).

[SVF]: https://github.com/SVF-tools/SVF
[RUPTA]: https://github.com/rustanlys/rupta
