# `LLVMModuleSet::getObjectNode` assertion — thread/closure reproducer bundle

Minimal standalone reproducer (plus the original benchmark case) for the
SVF assertion that `cargo-svf-guard check --backend saber` hit on
`case_08_send_sync_raw_wrapper` before the bitcode-rename arity fix:

```text
saber: /opt/SVF/svf-llvm/lib/LLVMModule.cpp:1098: SVF::NodeID
SVF::LLVMModuleSet::getObjectNode(const SVF::Value*): Assertion
`iter!=objSymMap.end() && "obj sym not found"' failed.
Aborted (core dumped)
```

## Verdict: pre-rename clean, post-rename crash → OUR rename pass, not upstream SVF

The bisect is decisive. Run `saber -leak` on the **pre-rename** module
(`merged.raw.bc`, straight llvm-link output) and on the **post-rename**
module (`merged.svf.bc`, after `cargo-ir-extract`'s rename pass):

| Artifact | Command | Image `cargo-svf-guard:e2e` (pre-fix, a981afb) | current HEAD (post-fix, d806b3f+) |
| --- | --- | --- | --- |
| `repro.merged.raw.bc` (pre-rename) | `saber -leak <bc>` | **exit 0**, no crash, no finding | n/a |
| `repro.merged.svf.bc.crashing` (post-rename) | `saber -leak <bc>` | **exit 134**, assertion above | n/a |
| `case_08.merged.raw.bc` (pre-rename) | `saber -leak <bc>` | **exit 0**, no crash | n/a |
| `case_08.merged.svf.bc.buggy` (post-rename) | `saber -leak <bc>` | **exit 134**, assertion above | n/a |
| `case_08` full `check --backend saber` | `cargo-svf-guard check …` | **exit 2** (`upstream_svf_assertion` status) | **exit 1** with `SVF-LEAK-002` (`saber -leak merged.svf.bc` exits 0 and prints the `NeverFree` report) |

Because the un-renamed module loads and analyzes cleanly, the crash is
introduced by our rename pass: the pre-fix renamer could collapse a
crate-declared 1-argument `extern "C" fn free` together with the 3-argument
`__rust_dealloc` shim, producing an **arity-inconsistent module** — a
symbol referenced under two different signatures — which SVF then rejects
while building its `objSymMap`. It is *not* an upstream SVF defect and
must not be reported as one.

Fixed by the signature/arity-aware rename targets in commit `d806b3f`
(`fix(extract): pub-fn roots + signature-aware rename + arity
validation`). After the fix the post-rename module loads cleanly and
SABER reports the intended `SVF-LEAK-002` — so this bundle doubles as a
**regression fixture**: any `saber -leak` run over
`repro.merged.svf.bc.crashing` must keep asserting only while the old
renamer is present; the current pipeline must never reproduce it.

## Reproduce

Using the hermetic image (SVF 631f4d1, LLVM 22.1.0, rustc 1.98.1):

```sh
# 1. The crashing module, standalone:
docker run --rm -v "$PWD/reproducers/svf_getObjectNode_thread_closure:/r:ro" \
  --entrypoint sh cargo-svf-guard:e2e \
  -c 'saber -leak /r/repro.merged.svf.bc.crashing; echo exit=$?'

# 2. The same module *before* the rename pass — no crash:
docker run --rm -v "$PWD/reproducers/svf_getObjectNode_thread_closure:/r:ro" \
  --entrypoint sh cargo-svf-guard:e2e \
  -c 'saber -leak /r/repro.merged.raw.bc; echo exit=$?'

# 3. Rebuild from source with the pre-fix toolchain (crashes), or with
#    current HEAD (must print the SVF-LEAK-002 report):
docker run --rm -v "$PWD/reproducers/svf_getObjectNode_thread_closure:/r" \
  --entrypoint sh cargo-svf-guard:e2e \
  -c 'cp -r /r /tmp/m && cd /tmp/m && rm -rf target && \
      cargo-svf-guard check --manifest-path /tmp/m/Cargo.toml --backend saber; echo exit=$?'
```

## Files

| File | What |
| --- | --- |
| `repro.rs` + `Cargo.toml` | minimal standalone crate: in-crate `extern "C" { malloc/free }`, a raw-pointer `Buf` with `write`/`read` deref methods, bitwise `Clone`, `Drop` → `free`, `Send`/`Sync`, and two `thread::spawn` drop closures. All ingredients verified necessary (stripping the thread closures, or the raw-deref methods, makes the pre-fix pipeline stop crashing). |
| `repro.merged.raw.bc` | pre-rename module (llvm-link output) — loads cleanly |
| `repro.merged.svf.bc.crashing` | post-rename module from the pre-fix renamer — asserts |
| `case_08.merged.raw.bc` / `case_08.merged.svf.bc.buggy` | the same pair from the original `case_08_send_sync_raw_wrapper` benchmark case |
| `assertion-log.txt` | verbatim `cargo-svf-guard check` stderr with the assertion |

Captured with image `cargo-svf-guard:e2e` at commit `a981afb` (pre-fix);
bisect re-verified against current HEAD (`d806b3f`+).