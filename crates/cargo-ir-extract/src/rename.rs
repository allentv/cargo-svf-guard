//! Symbol renames that make Rust allocation ABI visible to SABER.
//!
//! SABER classifies allocation/deallocation call sites by **exact callee
//! name** (`SaberCheckerAPI::getType` performs a map lookup for `malloc`,
//! `free`, `calloc`, `cfree`, …). Rust's allocator entry points reach
//! bitcode as v0-mangled symbols (`_RNvNtCs…_5alloc5alloc5alloc`), as
//! v0-mangled `__rustc` shim-crate symbols
//! (`_RNvCs<id>_7___rustc12___rust_alloc` — the shape rustc 1.9x actually
//! emits), or as `__rust_*`/`__rdl_*`/`exchange_malloc` shims, none of
//! which exist in that map.
//!
//! # Signature-aware target selection
//!
//! After `llvm-link`, this pass rewrites those symbols at the textual
//! `.ll` level to C names SVF already models. Crucially, each rule picks
//! its target from a per-class **alternate pool**, skipping any name whose
//! existing declaration (or an earlier rule's assignment) has a different
//! *arity*. Crates that declare `extern "C" { fn free(p: *mut u8); }`
//! directly therefore keep their 1-arg `free`, while the 3-arg
//! `__rust_dealloc` shim falls back to `cfree` — both SABER-classified,
//! no duplicate declarations, no arity-inconsistent module. (The previous
//! first-wins collapse produced exactly that inconsistency on case_08 and
//! tripped an SVF assertion while building the PAG.)
//!
//! Every rule class pool contains only names that are either in SABER's
//! checker map (`malloc`/`free`/`cfree`/…) or extapi-annotated for heap
//! flow (`realloc`/`mem_realloc`), so allocation semantics survive the
//! rewrite. The final [`validate_call_arities`] pass guarantees no call
//! site disagrees with its declaration — the module is rejected loudly at
//! extraction instead of asserting inside SVF.

use regex::Regex;
use std::collections::HashMap;
use std::sync::LazyLock;

/// Target family: SABER classification + ordered alternate pool. Pools are
/// ordered by semantic fidelity (zeroed alloc prefers `calloc`, etc.).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetClass {
    Alloc,
    Free,
    Realloc,
}

impl TargetClass {
    fn pool(self) -> &'static [&'static str] {
        match self {
            // All CK_ALLOC in SaberCheckerAPI.
            TargetClass::Alloc => &[
                "malloc",
                "calloc",
                "xmalloc",
                "safe_malloc",
                "oballoc",
                "lalloc",
                "xcalloc",
                "safexmalloc",
            ],
            // All CK_FREE in SaberCheckerAPI.
            TargetClass::Free => &[
                "free",
                "cfree",
                "safefree",
                "xfree",
                "vim_free",
                "sm_free",
                "free_all_mem",
            ],
            // Not CK-classified (SABER has no realloc source/sink) — flow
            // continuity comes from extapi's REALLOC_HEAP_RET annotations,
            // which both names carry.
            TargetClass::Realloc => &["realloc", "mem_realloc"],
        }
    }
}

struct Rule {
    pattern: &'static str,
    class: TargetClass,
    /// Parameter count of the *renamed* callee. Determines which pool
    /// names are safe to claim.
    arity: usize,
}

/// Every Rust allocator-ABI symbol shape observed across manglings
/// (v0 paths, legacy `_ZN…17h…`, `__rustc` shim crate, bare shims), with
/// its parameter count.
static RULES: LazyLock<Vec<(Rule, Regex)>> = LazyLock::new(|| {
    let specs: &[Rule] = &[
        // v0 paths: alloc::alloc::{alloc, alloc_zeroed, dealloc, realloc}
        Rule { pattern: r"@(_R[0-9A-Za-z_]*5alloc5alloc5alloc)\b", class: TargetClass::Alloc, arity: 2 },
        Rule { pattern: r"@(_R[0-9A-Za-z_]*5alloc5alloc12alloc_zeroed)\b", class: TargetClass::Alloc, arity: 2 },
        Rule { pattern: r"@(_R[0-9A-Za-z_]*5alloc5alloc6dealloc)\b", class: TargetClass::Free, arity: 3 },
        Rule { pattern: r"@(_R[0-9A-Za-z_]*5alloc5alloc7realloc)\b", class: TargetClass::Realloc, arity: 3 },
        // Legacy mangling (toolchains that still default to it).
        Rule { pattern: r"@(_ZN5alloc5alloc5alloc17h[0-9a-f]+)\b", class: TargetClass::Alloc, arity: 2 },
        Rule { pattern: r"@(_ZN5alloc5alloc12alloc_zeroed17h[0-9a-f]+)\b", class: TargetClass::Alloc, arity: 2 },
        Rule { pattern: r"@(_ZN5alloc5alloc6dealloc17h[0-9a-f]+)\b", class: TargetClass::Free, arity: 3 },
        Rule { pattern: r"@(_ZN5alloc5alloc7realloc17h[0-9a-f]+)\b", class: TargetClass::Realloc, arity: 3 },
        // v0-mangled `__rustc` shim-crate symbols (rustc 1.9x default):
        //   12___rust_alloc / 19___rust_alloc_zeroed / 14___rust_dealloc /
        //   16___rust_realloc + the ___rdl_* global-allocator hooks.
        Rule { pattern: r"@(_R[0-9A-Za-z_]*7___rustc[0-9]+___rust_alloc_zeroed)\b", class: TargetClass::Alloc, arity: 2 },
        Rule { pattern: r"@(_R[0-9A-Za-z_]*7___rustc[0-9]+___rdl_alloc_zeroed)\b", class: TargetClass::Alloc, arity: 2 },
        Rule { pattern: r"@(_R[0-9A-Za-z_]*7___rustc[0-9]+___rust_alloc)\b", class: TargetClass::Alloc, arity: 2 },
        Rule { pattern: r"@(_R[0-9A-Za-z_]*7___rustc[0-9]+___rust_dealloc)\b", class: TargetClass::Free, arity: 3 },
        Rule { pattern: r"@(_R[0-9A-Za-z_]*7___rustc[0-9]+___rust_realloc)\b", class: TargetClass::Realloc, arity: 4 },
        Rule { pattern: r"@(_R[0-9A-Za-z_]*7___rustc[0-9]+___rdl_alloc)\b", class: TargetClass::Alloc, arity: 2 },
        Rule { pattern: r"@(_R[0-9A-Za-z_]*7___rustc[0-9]+___rdl_dealloc)\b", class: TargetClass::Free, arity: 3 },
        Rule { pattern: r"@(_R[0-9A-Za-z_]*7___rustc[0-9]+___rdl_realloc)\b", class: TargetClass::Realloc, arity: 4 },
        // Pre-`box_new_uninit` toolchains route Box::new through
        // `alloc::exchange_malloc`.
        Rule { pattern: r"@(_R[0-9A-Za-z_]*15exchange_malloc)\b", class: TargetClass::Alloc, arity: 2 },
        Rule { pattern: r"@(_ZN5alloc15exchange_malloc17h[0-9a-f]+)\b", class: TargetClass::Alloc, arity: 2 },
        // Bare unmangled shims.
        Rule { pattern: r"@__rust_alloc\b", class: TargetClass::Alloc, arity: 2 },
        Rule { pattern: r"@__rust_alloc_zeroed\b", class: TargetClass::Alloc, arity: 2 },
        Rule { pattern: r"@__rust_dealloc\b", class: TargetClass::Free, arity: 3 },
        Rule { pattern: r"@__rust_realloc\b", class: TargetClass::Realloc, arity: 4 },
        Rule { pattern: r"@__rdl_alloc\b", class: TargetClass::Alloc, arity: 2 },
        Rule { pattern: r"@__rdl_alloc_zeroed\b", class: TargetClass::Alloc, arity: 2 },
        Rule { pattern: r"@__rdl_dealloc\b", class: TargetClass::Free, arity: 3 },
        Rule { pattern: r"@__rdl_realloc\b", class: TargetClass::Realloc, arity: 4 },
        Rule { pattern: r"@exchange_malloc\b", class: TargetClass::Alloc, arity: 2 },
    ];
    specs
        .iter()
        .map(|rule| {
            let re = Regex::new(rule.pattern).expect("static rename pattern must compile");
            (Rule {
                pattern: rule.pattern,
                class: rule.class,
                arity: rule.arity,
            }, re)
        })
        .collect()
});

/// Extract the `@name` from a single-line `declare … @name(…)` /
/// `define … @name(…)`, plus its top-level parameter count.
fn signature_of_definition(line: &str) -> Option<(String, usize)> {
    let trimmed = line.trim_start();
    if !(trimmed.starts_with("declare ") || trimmed.starts_with("define ")) {
        return None;
    }
    let at = trimmed.find('@')?;
    let rest = &trimmed[at + 1..];
    let open = rest.find('(')?;
    let name_end = rest[..open]
        .chars()
        .position(|c| !(c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '$'))
        .unwrap_or(open);
    if name_end == 0 {
        return None;
    }
    let name = format!("@{}", &rest[..name_end]);
    let params = &rest[open + 1..];
    // Vararg declarations legitimately accept any extra argument count —
    // mark them so validation skips instead of false-failing.
    let end = matching_paren(params).unwrap_or(params.len());
    if params[..end].contains("...") {
        return Some((name, usize::MAX));
    }
    Some((name, top_level_count(params)))
}

/// Index of the `)` closing the `(` that `params` starts inside, relative
/// to `params`'s start (params excludes the opening paren).
fn matching_paren(params: &str) -> Option<usize> {
    let mut depth = 1usize;
    for (idx, ch) in params.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

/// Count comma-separated items at depth 1 (types may nest `(){}[]`).
fn top_level_count(list: &str) -> usize {
    let end = matching_paren(list).unwrap_or(list.len());
    let inner = &list[..end];
    if inner.trim().is_empty() {
        return 0;
    }
    let mut depth = 0usize;
    let mut count = 1usize;
    for ch in inner.chars() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => count += 1,
            _ => {}
        }
    }
    count
}

/// Rewrite Rust allocator symbols in LLVM assembly text.
///
/// Returns the transformed text plus every distinct `(old, new)` rename
/// applied (in rule order). Fails only if a rule class exhausts its
/// alternate pool — practically unreachable (8+ names, ≤3 arities).
pub fn apply_rename_rules(ll: &str) -> Result<(String, Vec<(String, String)>), String> {
    // Signatures already present before any rewrite: name → arity.
    // Keyed WITHOUT the leading `@` to match pool names.
    let mut occupied: HashMap<String, usize> = HashMap::new();
    for line in ll.lines() {
        if let Some((name, arity)) = signature_of_definition(line) {
            occupied
                .entry(name.trim_start_matches('@').to_string())
                .or_insert(arity);
        }
    }
    // Target chosen by an earlier rule → its arity.
    let mut assigned: HashMap<&'static str, usize> = HashMap::new();

    let mut out = ll.to_string();
    let mut applied: Vec<(String, String)> = Vec::new();

    for (rule, pattern) in RULES.iter() {
        if !pattern.is_match(&out) {
            continue;
        }
        // First pool name that is free or already declared/assigned with
        // a compatible arity.
        let compatible = |name: &&&str| -> bool {
            let arity_ok = |taken: Option<usize>| taken.is_none_or(|a| a == rule.arity);
            arity_ok(occupied.get(**name).copied())
                && arity_ok(assigned.get(**name).copied())
        };
        let target = rule
            .class
            .pool()
            .iter()
            .find(compatible)
            .copied()
            .ok_or_else(|| {
                format!(
                    "rename pool exhausted for pattern {} (arity {})",
                    rule.pattern, rule.arity
                )
            })?;
        assigned.insert(target, rule.arity);

        for m in pattern.find_iter(&out) {
            let pair = (m.as_str().to_string(), format!("@{target}"));
            if !applied.contains(&pair) {
                applied.push(pair);
            }
        }
        out = pattern.replace_all(&out, format!("@{target}").as_str()).into_owned();
    }

    if !applied.is_empty() {
        out = collapse_duplicate_declarations(&out);
    }
    Ok((out, applied))
}

/// Drop repeated `declare` lines for the same global name (first wins).
///
/// Same-name declarations are same-arity by construction (the rename
/// allocator skips conflicting arities), so keeping one is sound; LLVM
/// rejects duplicate declarations with differing attributes.
fn collapse_duplicate_declarations(ll: &str) -> String {
    let mut seen: Vec<String> = Vec::new();
    let mut kept: Vec<&str> = Vec::new();
    for line in ll.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("declare ") {
            if let Some((name, _)) = signature_of_definition(trimmed) {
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

/// Reject modules where a call site's argument count disagrees with the
/// callee's declaration/definition — the exact inconsistency that made SVF
/// assert in `LLVMModuleSet::getObjectNode` (case_08). Runs after rename +
/// collapse; a mismatch means OUR rewrite went wrong, so extraction fails
/// loudly instead of feeding SVF a malformed module.
pub fn validate_call_arities(ll: &str) -> Result<(), String> {
    let mut signatures: HashMap<String, usize> = HashMap::new();
    for line in ll.lines() {
        if let Some((name, arity)) = signature_of_definition(line) {
            signatures.entry(name).or_insert(arity);
        }
    }

    let callee_re =
        Regex::new(r"(?:^|[^\w])(?:call|invoke)\b[^@]*@([0-9A-Za-z_.$]+)\s*\(").expect("static");
    for (line_no, line) in ll.lines().enumerate() {
        for caps in callee_re.captures_iter(line) {
            let name = format!("@{}", &caps[1]);
            let Some(&expected) = signatures.get(&name) else {
                continue; // callee defined elsewhere (linked at SVF side)
            };
            if expected == usize::MAX {
                continue; // vararg declaration: any count is legal
            }
            let after = &line[caps.get(0).unwrap().end()..];
            let Some(close_rel) = matching_paren_at(after) else {
                continue; // multi-line / unparseable — skip, don't fail
            };
            let actual = top_level_count(&after[..close_rel]);
            if actual != expected {
                return Err(format!(
                    "call-site arity mismatch for {name}: call passes {actual} argument(s) but \
                     declaration/definition has {expected} (line {})",
                    line_no + 1
                ));
            }
        }
    }
    Ok(())
}

/// Like [`matching_paren`] but for text that *starts inside* an already
/// opened `(` (returns the offset of the closing `)`).
fn matching_paren_at(from: &str) -> Option<usize> {
    let mut depth = 1usize;
    for (idx, ch) in from.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rename(ll: &str) -> (String, Vec<(String, String)>) {
        apply_rename_rules(ll).expect("rename pools must resolve")
    }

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
        let (out, applied) = rename(ll);
        assert!(out.contains("declare ptr @malloc(i64, i64)"));
        assert!(out.contains("declare void @free(ptr, i64, i64)"));
        assert!(out.contains("declare ptr @realloc(ptr, i64, i64)"));
        assert!(out.contains("call ptr @malloc(i64 4, i64 4)"));
        assert!(!out.contains("5alloc5alloc5alloc"));
        assert_eq!(applied.len(), 3, "deduped: {applied:?}");
        validate_call_arities(&out).expect("consistent module");
    }

    #[test]
    fn renames_v0_alloc_zeroed_but_not_longer_names() {
        let ll = "declare ptr @_RNvNtCsX_5alloc5alloc12alloc_zeroed(i64, i64)\n\
                   declare ptr @_RNvNtCsX_5alloc5alloc5allocator_special(i64)";
        let (out, _) = rename(ll);
        assert!(out.contains("@malloc(i64, i64)"), "zeroed joins the Alloc pool");
        // A hypothetical longer symbol sharing the prefix must survive:
        assert!(out.contains("_5alloc5alloc5allocator_special"));
    }

    #[test]
    fn renames_legacy_mangling_with_hash() {
        let ll = "declare ptr @_ZN5alloc5alloc5alloc17h9d1a2b3c4d5e6f701(i64, i64)";
        let (out, _) = rename(ll);
        assert_eq!(out, "declare ptr @malloc(i64, i64)");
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
        let (out, applied) = rename(ll);
        assert!(out.contains("declare noalias ptr @malloc(i64, i64 allocalign)"));
        assert!(out.contains("declare void @free(ptr, i64, i64)"));
        assert!(out.contains("call ptr @malloc(i64 %s, i64 %a)"));
        assert!(out.contains("call void @free(ptr %5, i64 %s, i64 %a)"));
        assert!(
            out.contains(
                "@_RNvCs1njKG4L9aB3_7___rustc35___rust_no_alloc_shim_is_unstable_v2 = private"
            ),
            "flag constant must survive"
        );
        assert_eq!(applied.len(), 3, "deduped: {applied:?}");
        validate_call_arities(&out).expect("consistent module");
    }

    #[test]
    fn crate_declared_one_arg_free_blocks_shim_reuse_case_08_shape() {
        // case_08 regression: the crate declares 1-arg malloc/free itself.
        // The 2/3-arg shims must fall back to other classified names
        // instead of colliding (the old collapse produced an
        // arity-inconsistent module that made SVF assert).
        let ll = r#"
declare ptr @malloc(i64)
declare void @free(ptr)
declare noalias ptr @_RNvCs1njKG4L9aB3_7___rustc12___rust_alloc(i64, i64 allocalign)
declare void @_RNvCs1njKG4L9aB3_7___rustc14___rust_dealloc(ptr, i64, i64)
define void @racing_drops() {
  %sz = call ptr @malloc(i64 64)
  call void @_RNvCs1njKG4L9aB3_7___rustc14___rust_dealloc(ptr %sz, i64 64, i64 8)
  call void @free(ptr %sz)
  ret void
}
"#;
        let (out, applied) = rename(ll);
        // Crate's own 1-arg signatures are untouched.
        assert!(out.contains("declare ptr @malloc(i64)"));
        assert!(out.contains("declare void @free(ptr)"));
        assert!(out.contains("call ptr @malloc(i64 64)"));
        assert!(out.contains("call void @free(ptr %sz)"));
        // Shims landed on distinct classified names.
        assert!(
            out.contains("declare noalias ptr @calloc(i64, i64 allocalign)")
                || out.contains("declare noalias ptr @xmalloc(i64, i64 allocalign)"),
            "2-arg shim got an Alloc-pool alternate: {applied:?}"
        );
        assert!(
            out.contains("declare void @cfree(ptr, i64, i64)")
                || out.contains("declare void @safefree(ptr, i64, i64)"),
            "3-arg shim got a Free-pool alternate: {applied:?}"
        );
        assert!(
            !out.contains("declare void @free(ptr, i64, i64)"),
            "no 3-arg free may coexist with 1-arg free"
        );
        validate_call_arities(&out).expect("module must be arity-consistent");
    }

    #[test]
    fn same_arity_rules_share_one_target_and_collapse() {
        let ll = r#"
declare ptr @_RNvNtCsX_5alloc5alloc5alloc(i64, i64)
declare ptr @_RNvCsY_7___rustc12___rust_alloc(i64, i64)
"#;
        let (out, _) = rename(ll);
        assert_eq!(
            out.matches("declare ptr @malloc(").count(),
            1,
            "same-arity dupes collapse to one declaration:\n{out}"
        );
        validate_call_arities(&out).expect("consistent");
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
        let (out, _) = rename(ll);
        assert!(out.contains("declare ptr @malloc(i64, i64)"));
        assert!(out.contains("declare void @free(ptr, i64, i64)"));
        assert!(out.contains("declare ptr @realloc(ptr, i64, i64, i64)"));
        // Longer names sharing a substring must survive (word boundaries).
        assert!(out.contains("@my_exchange_malloc_wrapper"));
        assert!(out.contains("@exchange_malloc_guarded"));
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
        let (out, applied) = rename(ll);
        assert_eq!(out, ll, "no renames expected");
        assert!(applied.is_empty());
    }

    #[test]
    fn rejects_arity_mismatched_modules() {
        // The case_08 failure shape: call passes 1 arg, decl has 3.
        let bad = r#"
declare void @free(ptr, i64, i64)
define void @f(ptr %p) {
  call void @free(ptr %p)
  ret void
}
"#;
        let err = validate_call_arities(bad).unwrap_err();
        assert!(err.contains("@free"), "{err}");
        assert!(err.contains("1 argument"), "{err}");

        let good = r#"
declare void @free(ptr, i64, i64)
define void @f(ptr %p, i64 %s, i64 %a) {
  call void @free(ptr %p, i64 %s, i64 %a)
  ret void
}
"#;
        validate_call_arities(good).expect("consistent");
    }

    #[test]
    fn validator_handles_invoke_and_nested_types() {
        let ll = r#"
declare void @cleanup({ ptr, i64 } %agg, ptr %p)
define void @f({ ptr, i64 } %g, ptr %p) {
  invoke void @cleanup({ ptr, i64 } %g, ptr %p) to label %ok unwind label %un
ok:
  ret void
un:
  ret void
}
"#;
        validate_call_arities(ll).expect("invoke + struct arg types parse");
    }

    #[test]
    fn output_is_deterministic() {
        let ll = "declare ptr @_R5alloc5alloc5alloc(i64)\ndeclare void @__rust_dealloc(ptr)";
        let first = rename(ll);
        let second = rename(ll);
        assert_eq!(first, second);
    }
}
