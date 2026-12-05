//! End-to-end extraction test: a real `cargo build --emit=llvm-bc` on a
//! fixture crate (path dependency included), bitcode discovery, merge,
//! rename, and cache freshness.
//!
//! The LLVM tools are stubbed with shell scripts so the test exercises
//! *our* pipeline deterministically on any host; the real `llvm-link` /
//! `llvm-dis` / `llvm-as` integration is covered by the Docker E2E suite.

use std::fs;
use std::path::{Path, PathBuf};

use cargo_ir_extract::{extract_bitcode, ExtractConfig};

fn write_executable(path: &Path, contents: &str) {
    fs::write(path, contents).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

/// Stub LLVM tools. `llvm-dis` always emits a module containing one Rust
/// v0-mangled allocator symbol so the rename pass has real work to do.
fn make_stub_llvm(dir: &Path) {
    write_executable(
        &dir.join("llvm-link"),
        r#"#!/bin/sh
# usage: llvm-link -o OUT IN...
[ "$1" = "-o" ] || { echo "bad args" >&2; exit 1; }
out="$2"; shift 2
: > "$out" || exit 1
for f in "$@"; do cat "$f" >> "$out" || exit 1; done
"#,
    );
    write_executable(
        &dir.join("llvm-dis"),
        r#"#!/bin/sh
# usage: llvm-dis IN -o OUT
[ "$2" = "-o" ] || { echo "bad args" >&2; exit 1; }
printf 'declare ptr @_RNvNtCs6i54tJFfzR_5alloc5alloc5alloc(i64, i64)\ndefine ptr @demo() {\n  ret ptr @_RNvNtCs6i54tJFfzR_5alloc5alloc5alloc(i64 4, i64 4)\n}\n' > "$3"
"#,
    );
    write_executable(
        &dir.join("llvm-as"),
        r#"#!/bin/sh
# usage: llvm-as IN -o OUT
[ "$2" = "-o" ] || { echo "bad args" >&2; exit 1; }
cp "$1" "$3"
"#,
    );
}

/// Fixture workspace: a root crate plus a local path dependency, so both
/// are expected in the merged module.
fn make_fixture(root: &Path) -> PathBuf {
    let dep = root.join("local_dep");
    fs::create_dir_all(dep.join("src")).unwrap();
    fs::write(
        dep.join("Cargo.toml"),
        r#"[package]
name = "local-dep"
version = "0.1.0"
edition = "2021"

[workspace]
"#,
    )
    .unwrap();
    fs::write(
        dep.join("src/lib.rs").canonicalize().unwrap_or(dep.join("src/lib.rs")),
        "pub fn helper() -> i32 { 7 }\n",
    )
    .unwrap();

    let root_crate = root.join("fixture");
    fs::create_dir_all(root_crate.join("src")).unwrap();
    fs::write(
        root_crate.join("Cargo.toml"),
        format!(
            r#"[package]
name = "fixture"
version = "0.1.0"
edition = "2021"

[dependencies]
local-dep = {{ path = "../local_dep" }}

[workspace]
"#
        ),
    )
    .unwrap();
    fs::write(
        root_crate.join("src/lib.rs"),
        "pub fn leaky() -> i32 {\n    let b = Box::new(42i32);\n    unsafe { *Box::into_raw(b) }\n}\n",
    )
    .unwrap();
    root_crate.join("Cargo.toml")
}

#[test]
fn extracts_builds_merges_renames_and_caches() {
    let sandbox = std::env::temp_dir().join(format!(
        "svf-guard-extract-e2e-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&sandbox);
    fs::create_dir_all(&sandbox).unwrap();

    let manifest = make_fixture(&sandbox);
    let stub_dir = sandbox.join("llvm-stub");
    fs::create_dir_all(&stub_dir).unwrap();
    make_stub_llvm(&stub_dir);

    let config = ExtractConfig {
        manifest_path: manifest.clone(),
        cache_base: Some(sandbox.join("cache-base")),
        llvm_dir: Some(stub_dir),
        build_timeout: std::time::Duration::from_secs(600),
    };

    // Run 1: full cold extraction (Cargo.lock doesn't exist yet).
    let first = extract_bitcode(&config).expect("first extraction");
    assert_eq!(first.crate_name, "fixture");
    assert!(
        !first.cache_hit,
        "cold run must compile and link from scratch"
    );

    // Real bitcode must have been produced by cargo for both local crates.
    assert!(first.dep_bcs.len() >= 2, "inputs: {:?}", first.dep_bcs);
    for bc in &first.dep_bcs {
        let bytes = fs::read(bc).unwrap();
        assert_eq!(
            &bytes[..4],
            b"BC\xc0\xde",
            "{} is not LLVM bitcode",
            bc.display()
        );
    }

    // Merge + rename artifacts exist; the mangled symbol was rewritten.
    assert!(first.merged_bc.is_file());
    assert!(first.merged_ll.is_file());
    let merged_ll = fs::read_to_string(&first.merged_ll).unwrap();
    assert!(
        merged_ll.contains("@malloc"),
        "rename pass must rewrite the allocator symbol:\n{merged_ll}"
    );
    assert!(!merged_ll.contains("5alloc5alloc5alloc"));
    assert!(
        !first.renamed_symbols.is_empty(),
        "renames recorded: {:?}",
        first.renamed_symbols
    );

    // Runs 2 and 3: `cargo metadata` materializes Cargo.lock before the
    // key is read, so the key is stable from run 1; identical inputs must
    // be cache hits with byte-identical artifact locations.
    let second = extract_bitcode(&config).expect("second extraction");
    assert_eq!(
        first.cache_dir, second.cache_dir,
        "lock exists before the key is computed, so the key never drifts"
    );
    assert!(second.cache_hit, "unchanged inputs must hit the cache");
    let third = extract_bitcode(&config).expect("third extraction");
    assert!(third.cache_hit);
    assert_eq!(second.merged_bc, third.merged_bc);

    fs::remove_dir_all(&sandbox).ok();
}
