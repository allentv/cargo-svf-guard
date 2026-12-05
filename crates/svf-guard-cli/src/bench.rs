//! `cargo-svf-guard bench` — deterministic 3-condition benchmark sweep.

use crate::BenchArgs;

pub fn run(args: BenchArgs) -> anyhow::Result<i32> {
    // Suite runner lands with the benchmark cases (Phase 4).
    let _ = &args;
    anyhow::bail!("bench harness not yet wired")
}
