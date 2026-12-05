//! Symbol renames that make Rust allocation ABI visible to SABER.
//!
//! SABER classifies allocation/deallocation call sites by **exact callee
//! name** (`SaberCheckerAPI::getType` performs a map lookup for `malloc`,
//! `free`, `realloc`, `calloc`, `fopen`, `fclose`, ...). Rust's allocator
//! entry points reach bitcode as v0-mangled symbols
//! (`_RNvNtCs…_5alloc5alloc5alloc`) or as `__rust_*`/`__rdl_*` shims, none
//! of which exist in that map — so leak/double-free slices would see no
//! sources at all.
//!
//! After `llvm-link`, this pass rewrites those symbols at the textual `.ll`
//! level to the C names SVF already models (bodies come from SVF's
//! `extapi.bc`, whose annotated functions are merged *by name* while keeping
//! the application's own declaration signature — so type-matched linking is
//! not required). Renames are purely local to the cached analysis artifact;
//! the user's compiled outputs are never touched.
//!
//! Both legacy (`_ZN…17h<hash>`) and v0 (`_R…`) manglings are handled; v0
//! is the rustc default as of 1.9x. `\b` anchors are safe because both
//! patterns only match within `[0-9A-Za-z_]` symbol characters.

use regex::Regex;
use std::sync::LazyLock;

/// `(pattern, replacement)` rename rules. Replacement is applied only to
/// global symbol references (`@name`), never to local values (`%name`).
static RULES: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    // Rust v0 mangling: nested path `alloc::alloc::alloc` ⇒
    // `_RNvNtCs<crateid>_5alloc5alloc5alloc`. The trailing \b prevents
    // matching longer names that merely start with the pattern.
    let v0 = [
        (r"@(_R[0-9A-Za-z_]*5alloc5alloc5alloc)\b", "@malloc"),
        (r"@(_R[0-9A-Za-z_]*5alloc5alloc12alloc_zeroed)\b", "@malloc"),
        (r"@(_R[0-9A-Za-z_]*5alloc5alloc6dealloc)\b", "@free"),
        (r"@(_R[0-9A-Za-z_]*5alloc5alloc7realloc)\b", "@realloc"),
    ];
    // Legacy mangling (`_ZN5alloc5alloc5alloc17h<hash>`), kept for
    // toolchains or builds that still default to it.
    let legacy = [
        (r"@(_ZN5alloc5alloc5alloc17h[0-9a-f]+)\b", "@malloc"),
        (
            r"@(_ZN5alloc5alloc12alloc_zeroed17h[0-9a-f]+)\b",
            "@malloc",
        ),
        (r"@(_ZN5alloc5alloc6dealloc17h[0-9a-f]+)\b", "@free"),
        (r"@(_ZN5alloc5alloc7realloc17h[0-9a-f]+)\b", "@realloc"),
    ];
    // Unmangled shims: allocator ABI symbols (`#[rustc_std_internal_symbol]`)
    // and rustc's generated global-allocator hooks.
    let shims = [
        (r"@__rust_alloc\b", "@malloc"),
        (r"@__rust_alloc_zeroed\b", "@malloc"),
        (r"@__rust_dealloc\b", "@free"),
        (r"@__rust_realloc\b", "@realloc"),
        (r"@__rdl_alloc\b", "@malloc"),
        (r"@__rdl_alloc_zeroed\b", "@malloc"),
        (r"@__rdl_dealloc\b", "@free"),
        (r"@__rdl_realloc\b", "@realloc"),
        (r"@exchange_malloc\b", "@malloc"),
    ];

    v0.into_iter()
        .chain(legacy)
        .chain(shims)
        .map(|(pattern, replacement)| {
            (
                Regex::new(pattern).expect("static rename pattern must compile"),
                replacement,
            )
        })
        .collect()
});

/// Rewrite Rust allocator symbols in LLVM assembly text.
///
/// Returns the transformed text plus every distinct `(old, new)` rename
/// applied (in rule order) so callers can log exactly what was modeled.
pub fn apply_rename_rules(ll: &str) -> (String, Vec<(String, String)>) {
    let mut out = ll.to_string();
    let mut applied: Vec<(String, String)> = Vec::new();
    for (pattern, replacement) in RULES.iter() {
        if !pattern.is_match(&out) {
            continue;
        }
        for m in pattern.find_iter(&out) {
            let pair = (m.as_str().to_string(), (*replacement).to_string());
            if !applied.contains(&pair) {
                applied.push(pair);
            }
        }
        out = pattern.replace_all(&out, *replacement).into_owned();
    }
    (out, applied)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renames_v0_mangled_alloc_dealloc_realloc() {
        let ll = r#"
declare ptr @_RNvNtCs6i54tJFfzR_5alloc5alloc5alloc(i64, i64)
declare void @_RNvNtCs6i54tJFfzR_5alloc5alloc6dealloc(ptr, i64, i64)
declare ptr @_RNvNtCs6i54tJFfzR_5alloc5alloc7realloc(ptr, i64, i64)
define ptr @_RNvCs1_5leaky() {
  %p = call ptr @_RNvNtCs6i54tJFfzR_5alloc5alloc5alloc(i64 4, i64 4)
  ret ptr %p
}
"#;
        let (out, applied) = apply_rename_rules(ll);
        assert!(out.contains("declare ptr @malloc(i64, i64)"));
        assert!(out.contains("declare void @free(ptr, i64, i64)"));
        assert!(out.contains("declare ptr @realloc(ptr, i64, i64)"));
        assert!(out.contains("call ptr @malloc(i64 4, i64 4)"));
        assert!(!out.contains("5alloc5alloc5alloc"));
        assert_eq!(applied.len(), 3, "deduped rename list: {applied:?}");
    }

    #[test]
    fn renames_v0_alloc_zeroed_but_not_longer_names() {
        let ll = "declare ptr @_RNvNtCsX_5alloc5alloc12alloc_zeroed(i64, i64)\n\
                   declare ptr @_RNvNtCsX_5alloc5alloc5allocator_special(i64)";
        let (out, _) = apply_rename_rules(ll);
        assert!(out.contains("@malloc(i64, i64)"));
        // A hypothetical longer symbol sharing the prefix must survive:
        assert!(out.contains("_5alloc5alloc5allocator_special"));
    }

    #[test]
    fn renames_legacy_mangling_with_hash() {
        let ll = "declare ptr @_ZN5alloc5alloc5alloc17h9d1a2b3c4d5e6f701(i64, i64)";
        let (out, _) = apply_rename_rules(ll);
        assert_eq!(out, "declare ptr @malloc(i64, i64)");
    }

    #[test]
    fn renames_unmangled_shims_without_prefix_collisions() {
        let ll = r#"
declare ptr @__rust_alloc(i64, i64)
declare ptr @__rust_alloc_zeroed(i64, i64)
declare void @__rust_dealloc(ptr, i64, i64)
declare ptr @__rust_realloc(ptr, i64, i64, i64)
declare void @__rdl_dealloc(ptr, i64, i64)
declare ptr @my_exchange_malloc_wrapper(i64)
declare void @exchange_malloc_guarded(ptr)
"#;
        let (out, _) = apply_rename_rules(ll);
        assert!(out.contains("declare ptr @malloc(i64, i64)"));
        assert!(out.contains("declare void @free(ptr, i64, i64)"));
        assert!(out.contains("declare ptr @realloc(ptr, i64, i64, i64)"));
        // Longer names sharing a substring must not be renamed
        // (word-boundary anchoring), and the shims themselves must be gone.
        assert!(out.contains("@my_exchange_malloc_wrapper"));
        assert!(out.contains("@exchange_malloc_guarded"));
        assert!(!out.contains("@exchange_malloc("));
        assert!(!out.contains("__rust_alloc"));
        assert!(!out.contains("__rdl_dealloc"));
    }

    #[test]
    fn leaves_local_values_and_unrelated_globals_alone() {
        let ll = r#"
%malloc = load ptr, ptr @allocator_state
%free = call ptr @unrelated_function(i64 1)
call void @printf(ptr @.str)
"#;
        let (out, applied) = apply_rename_rules(ll);
        assert_eq!(out, ll, "no renames expected");
        assert!(applied.is_empty());
    }

    #[test]
    fn output_is_deterministic() {
        let ll = "declare ptr @_R5alloc5alloc5alloc(i64)\ndeclare void @__rust_dealloc(ptr)";
        let first = apply_rename_rules(ll);
        let second = apply_rename_rules(ll);
        assert_eq!(first, second);
    }
}
