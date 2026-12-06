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

1. **Extract** — the crate (plus workspace/path dependencies) is rebuilt with
   full debug info under `target/svf-cache/`; `<key>` hashes `Cargo.toml`,
   every local package's `.rs` sources, `Cargo.lock`, `rustc -vV`, and the
   extraction flags. When `<key>/merged.svf.bc` already exists the whole
   pipeline is skipped (no cargo build, no relink); on a miss, the cargo
   build itself reuses the stable `svf-cache/cargo-target/`, so an edited
   `src/lib.rs` costs one incremental compile plus a seconds-fast relink.
   `std`/`core`/`alloc` are never linked in — they stay external calls that
   SVF answers from its built-in allocator summaries.
2. **Rename** — SABER classifies allocation sites by *exact callee name*.
   Rust's allocator ABI reaches bitcode as v0-mangled `__rustc` shim symbols;
   a deterministic `.ll` rewrite maps them (and `alloc::alloc::*`, legacy
   manglings, `__rdl_*` hooks) onto the C names SVF models, so leak and
   double-free slicing works on real Rust modules.
3. **Analyze** — pluggable backends behind one trait: `saber` (leak,
   double-free, file-descriptor checkers — one invocation each, upstream
   dispatches a single checker per run), `wpa` (Andersen points-to plus the
   abstract-execution null-deref/buffer-overflow detectors in `no-main` entry
   mode for libraries), and `rupta` (MIR pointer analysis).
4. **Translate** — SVF's terminal findings plus their embedded
   `!DILocation` fragments become `SourceSpan`s (`src/lib.rs:line:col`),
   value-flow traces, and per-rule structural constraints. Findings that only
   point into `std`/sysroot sources are dropped — that is what keeps the
   negative controls clean.

## Design notes & motivation

### Why this exists

- **Linters can't catch these bugs.** `cargo check` and `cargo clippy` make
  sure your code compiles and follows style rules — not that it frees what
  it allocates. All 12 example programs in this repo pass both tools, yet 10
  of them hide real bugs: leaks, double frees, use-after-free, out-of-bounds
  writes.
- **Running the code isn't enough either.** Tools like Miri and AddressSanitizer
  only find bugs that your tests actually hit. We analyze the whole program in
  one pass, so even code paths your tests never reach get checked — no matter
  which branch, thread, or foreign-function call the bug hides behind.
- **AI agents need facts, not opinions.** Reports come back in the same
  format as rustc errors — file, line, column — plus JSON for tools, a
  step-by-step trace of how the bug happens, and a concrete hint at the fix.
  The result is fully deterministic: same input, same output, every time.
  **No LLM in the loop: exit codes and parsed diagnostics are the only
  oracles.**
- **The analysis engine we use speaks C, not Rust.** SVF (from UNSW) has
  mature bug checkers, but it identifies memory functions by their exact
  names — `malloc`, `free`, and friends. Rust's compiler renames those
  symbols beyond recognition, so on unmodified Rust code SVF finds nothing
  at all — silently. Most of this project is the translation layer that
  makes SVF understand Rust.

### Key design decisions

- **Everything ships in one Docker image.** SVF, LLVM, RUPTA, and Rust are
  all pinned to exact versions inside the image, so results are identical on
  any machine, and the host only needs Docker — nothing to install or
  configure.
- **Same input, same output — always.** Tool arguments, ordering, and locale
  are all fixed, and reports contain no timestamps. Timeouts and missing
  tools are reported as explicit errors, never mistaken for "no bugs found."
  Because output is byte-for-byte reproducible, any change in results is a
  real regression, not noise.
- **Reports look like rustc errors.** Every finding is a familiar
  `file.rs:line:col` location, delivered as JSON with a version number
  (`v1.0.0`). Existing tools (editors, CI) can render it as-is, and we only
  ever add fields — never break existing consumers.
- **We'd rather stay quiet than cry wolf.** A checker that flags the same
  code twice for two different reasons gets ignored. Findings that point
  only into the standard library are skipped, and obviously-safe cases are
  suppressed — but anything we can't classify is always reported. The two
  known-safe example programs must come back with zero diagnostics, and that
  is tested on every change.
- **A small translation layer does the heavy lifting.** Rust's allocator
  symbols are rewritten to the C names SVF expects before analysis, and
  SVF's terminal output is converted back into spans, traces, and fix hints
  afterwards. Both steps have regression tests — an earlier bug in the
  rewrite once caused SVF to crash outright, and the reproducer is kept
  in `reproducers/` so it can't happen again.
- **Results are cached.** A fingerprint of your sources decides whether
  anything needs to run at all; if nothing changed, the whole pipeline is
  skipped. After an edit, you pay for one incremental compile plus a fast
  relink — not a full rebuild.
- **Each checker runs separately.** SVF's leak, double-free, and
  file-handle checkers can't share one process (it would only run the
  first), so we invoke them one at a time to keep full coverage.
- **The 12 example programs are the specification.** `bench` fails unless
  all 10 buggy programs are flagged, both safe programs come back clean, and
  every program passes `cargo check` and `clippy`. New behavior is only
  accepted when this gate stays green — the tests speak louder than prose.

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
