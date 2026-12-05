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
        (r"@(_R[0-9A-Za-z_]*5alloc5alloc12alloc_zeroed)\b", "@calloc"),
        (r"@(_R[0-9A-Za-z_]*5alloc5alloc6dealloc)\b", "@free"),
        (r"@(_R[0-9A-Za-z_]*5alloc5alloc7realloc)\b", "@realloc"),
    ];
    // Legacy mangling (`_ZN5alloc5alloc5alloc17h<hash>`), kept for
    // toolchains or builds that still default to it.
    let legacy = [
        (r"@(_ZN5alloc5alloc5alloc17h[0-9a-f]+)\b", "@malloc"),
        (
            r"@(_ZN5alloc5alloc12alloc_zeroed17h[0-9a-f]+)\b",
            "@calloc",
        ),
        (r"@(_ZN5alloc5alloc6dealloc17h[0-9a-f]+)\b", "@free"),
        (r"@(_ZN5alloc5alloc7realloc17h[0-9a-f]+)\b", "@realloc"),
    ];
    // v0-mangled `__rustc` shim-crate symbols — this is the shape rustc
    // 1.9x actually emits for the allocator ABI (the shims live in the
    // synthetic `__rustc` crate, so their paths read
    // `_RNvCs<id>_7___rustc12___rust_alloc`, not the bare name):
    //   12___rust_alloc / 19___rust_alloc_zeroed / 14___rust_dealloc /
    //   16___rust_realloc and the `___rdl_*` global-allocator hooks.
    //
    // Each distinct Rust symbol maps to a DISTINCT classified C name: two
    // symbols renamed to the same name in one module produce duplicate
    // `declare`s with different attributes, which `llvm-as` rejects. All
    // targets are SABER-classified (`malloc`/`calloc`/`free`/…) and/or
    // extapi-annotated (`xmalloc`/`safe_malloc`/`mem_realloc`/`safefree`),
    // so allocation semantics stay modeled after the rewrite.
    // Zeroed forms are listed first so the shorter `___rust_alloc` rule
    // never races them (`\b` already prevents it; ordering documents why).
    let rustc_shims = [
        (r"@(_R[0-9A-Za-z_]*7___rustc[0-9]+___rust_alloc_zeroed)\b", "@calloc"),
        (r"@(_R[0-9A-Za-z_]*7___rustc[0-9]+___rdl_alloc_zeroed)\b", "@safe_malloc"),
        (r"@(_R[0-9A-Za-z_]*7___rustc[0-9]+___rust_alloc)\b", "@malloc"),
        (r"@(_R[0-9A-Za-z_]*7___rustc[0-9]+___rust_dealloc)\b", "@free"),
        (r"@(_R[0-9A-Za-z_]*7___rustc[0-9]+___rust_realloc)\b", "@realloc"),
        (r"@(_R[0-9A-Za-z_]*7___rustc[0-9]+___rdl_alloc)\b", "@xmalloc"),
        (r"@(_R[0-9A-Za-z_]*7___rustc[0-9]+___rdl_dealloc)\b", "@safefree"),
        (r"@(_R[0-9A-Za-z_]*7___rustc[0-9]+___rdl_realloc)\b", "@mem_realloc"),
        // Pre-`box_new_uninit` toolchains route Box::new through
        // `alloc::exchange_malloc` (legacy and v0 forms).
        (r"@(_R[0-9A-Za-z_]*15exchange_malloc)\b", "@malloc"),
        (r"@(_ZN5alloc15exchange_malloc17h[0-9a-f]+)\b", "@malloc"),
    ];

    // Bare unmangled shims: `#[rustc_std_internal_symbol]` exports seen
    // when the symbols reach bitcode without the `__rustc` crate path.
    let shims = [
        (r"@__rust_alloc\b", "@malloc"),
        (r"@__rust_alloc_zeroed\b", "@calloc"),
        (r"@__rust_dealloc\b", "@free"),
        (r"@__rust_realloc\b", "@realloc"),
        (r"@__rdl_alloc\b", "@xmalloc"),
        (r"@__rdl_alloc_zeroed\b", "@safe_malloc"),
        (r"@__rdl_dealloc\b", "@safefree"),
        (r"@__rdl_realloc\b", "@mem_realloc"),
        (r"@exchange_malloc\b", "@malloc"),
    ];

    v0.into_iter()
        .chain(legacy)
        .chain(rustc_shims)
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
    if !applied.is_empty() {
        out = collapse_duplicate_declarations(&out);
    }
    (out, applied)
}

/// Drop repeated `declare` lines for the same global name (first wins).
///
/// Distinct Rust symbols can map to one C name — e.g. `alloc::alloc::alloc`
/// and the `__rustc` shim both become `@malloc` — and LLVM rejects a module
/// that declares the same function twice with different attributes. Keeping
/// a single declaration is sound because the parameter *types* of all
/// renamed alloc/free forms agree; only attributes differ. A genuine
/// parameter-count clash would fail loudly at `llvm-as` instead of silently
/// producing wrong IR.
fn collapse_duplicate_declarations(ll: &str) -> String {
    let mut seen: Vec<String> = Vec::new();
    let mut kept: Vec<&str> = Vec::new();
    for line in ll.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("declare ") {
            if let Some(name) = global_name_of_declare(trimmed) {
                if seen.contains(&name) {
                    continue;
                }
                seen.push(name);
            }
        }
        kept.push(line);
    }
    let mut out = kept.join("\n");
    if ll.ends_with('\n') && !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Extract the `@name` from a single-line `declare … @name(…)`.
fn global_name_of_declare(declare_line: &str) -> Option<String> {
    let at = declare_line.find('@')?;
    let rest = &declare_line[at + 1..];
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '$'))
        .unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    Some(format!("@{}", &rest[..end]))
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
        assert!(out.contains("@calloc(i64, i64)"), "zeroed ⇒ calloc");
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
    fn renames_v0_rustc_shim_crate_symbols_observed_in_real_bitcode() {
        // Verbatim symbols captured from rustc 1.98.1 output
        // (`--emit=llvm-bc`, debug, on a Box-based crate).
        let ll = r#"
declare noalias ptr @_RNvCs1njKG4L9aB3_7___rustc12___rust_alloc(i64, i64 allocalign)
declare void @_RNvCs1njKG4L9aB3_7___rustc14___rust_dealloc(ptr, i64, i64)
declare ptr @_RNvCs1njKG4L9aB3_7___rustc19___rust_alloc_zeroed(i64, i64)
@_RNvCs1njKG4L9aB3_7___rustc35___rust_no_alloc_shim_is_unstable_v2 = private unnamed_addr constant i8 0
define internal { ptr, i64 } @alloc_impl_runtime(i64 %s, i64 %a, i1 zeroext %z) {
  %5 = call ptr @_RNvCs1njKG4L9aB3_7___rustc12___rust_alloc(i64 %s, i64 %a)
  call void @_RNvCs1njKG4L9aB3_7___rustc14___rust_dealloc(ptr %5, i64 %s, i64 %a)
  ret { ptr, i64 } zeroinitializer
}
"#;
        let (out, applied) = apply_rename_rules(ll);
        assert!(out.contains("declare noalias ptr @malloc(i64, i64 allocalign)"));
        assert!(out.contains("declare void @free(ptr, i64, i64)"));
        assert!(out.contains("declare ptr @calloc(i64, i64)"), "zeroed ⇒ calloc");
        assert!(out.contains("call ptr @malloc(i64 %s, i64 %a)"));
        assert!(out.contains("call void @free(ptr %5, i64 %s, i64 %a)"));
        // The unstable-shim *flag* is a constant, not an allocator — its
        // name merely shares the `___rustc` crate prefix.
        assert!(
            out.contains(
                "@_RNvCs1njKG4L9aB3_7___rustc35___rust_no_alloc_shim_is_unstable_v2 = private"
            ),
            "flag constant must survive"
        );
        assert_eq!(applied.len(), 3, "deduped: {applied:?}");
    }

    #[test]
    fn renames_rdl_global_allocator_hooks() {
        let ll = r#"
declare ptr @_RNvCs9x_7___rustc11___rdl_alloc(i64, i64)
declare void @_RNvCs9x_7___rustc13___rdl_dealloc(ptr, i64, i64)
declare ptr @_RNvCs9x_7___rustc16___rust_realloc(ptr, i64, i64, i64)
"#;
        let (out, _) = apply_rename_rules(ll);
        // Each rdl hook gets its own classified target so no two decls in
        // the module collide on one name.
        assert!(out.contains("declare ptr @xmalloc(i64, i64)"));
        assert!(out.contains("declare void @safefree(ptr, i64, i64)"));
        assert!(out.contains("declare ptr @realloc(ptr, i64, i64, i64)"));
        assert!(!out.contains("__rdl_"), "{out}");
    }

    #[test]
    fn output_is_deterministic() {
        let ll = "declare ptr @_R5alloc5alloc5alloc(i64)\ndeclare void @__rust_dealloc(ptr)";
        let first = apply_rename_rules(ll);
        let second = apply_rename_rules(ll);
        assert_eq!(first, second);
    }
}
