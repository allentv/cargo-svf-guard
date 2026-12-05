//! `cargo-ir-extract` — builds crates with full debug info, collects their
//! LLVM bitcode, and merges crate + local-dependency bitcode into a single
//! cached `merged.svf.bc` for whole-program analysis.
//!
//! Caching contract: artifacts live under `target/svf-cache/<key>/` where
//! `<key>` hashes the crate's `Cargo.lock`, the rustc version string
//! (including LLVM version), and the extraction flags. Dependency builds are
//! cached in a private `cargo-target/`; the merged module is relinked only
//! when an input `.bc` actually changes, so re-checking a modified
//! `src/lib.rs` costs one incremental compile plus a fast relink.

#![forbid(unsafe_code)]

mod extract;
mod rename;
mod roots;

pub use extract::{
    cache_key, extract_bitcode, CacheKeyInput, ExtractConfig, ExtractedBitcode, RUSTC_FLAGS,
};
pub use rename::{apply_rename_rules, validate_call_arities};
pub use roots::inject_root_globals;
