//! Address-taken root globals for SABER's source registration.
//!
//! SABER's `LeakChecker` only registers an allocation site as a slice
//! source when the enclosing function is *used*: `LLVMUtil::isUncalledFunction`
//! returns true (→ source skipped) when a function has no call-site user,
//! is not address-taken, and is not `main`. Library crates have no `main`,
//! and their public entry functions frequently have no in-module caller —
//! so on case_02 the allocation wrapper-walk terminated inside an uncalled
//! `pub fn` and SABER ran with **zero sources**, reporting nothing even
//! though the rename had classified every site correctly.
//!
//! Fix: after the rename pass, emit one internal constant array pointing
//! at every symbol that corresponds to a **`pub fn` declared in the
//! crate's own sources** (discovered by scanning `src/**/*.rs`). Taking
//! each entry's address makes it count as used.
//!
//! Scope discipline (learned from over-rooting): eligibility is driven by
//! the *source-declared public surface*, never by symbol-name heuristics
//! alone. Rooting private helpers or std-internal instantiations (e.g. a
//! closure inside a private `try_new`, or `core::option::map`
//! instantiations whose type arguments mention the crate) registers
//! allocation slices that legitimately transfer ownership out of their
//! frame and yields full-leak false positives on clean RAII code.

use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;

/// `pub fn <name>` — including `pub unsafe fn`, `pub const fn`, and
/// `pub extern "C" fn` declarations; excludes `pub(crate)`/`pub(super)`.
static PUB_FN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\bpub\s+(?:unsafe\s+)?(?:const\s+)?(?:extern\s+"[^"]*"\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)"#)
        .expect("static pub-fn pattern")
});

/// Collect `pub fn` names from every `*.rs` file under `<crate_root>/src`
/// (sorted walk → deterministic set).
fn pub_fn_names(crate_root: &Path) -> Vec<String> {
    let src = crate_root.join("src");
    let mut files: Vec<PathBuf> = Vec::new();
    collect_rs_files(&src, &mut files);
    files.sort();
    let mut names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for file in files {
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        for caps in PUB_FN_RE.captures_iter(&text) {
            names.insert(caps[1].to_string());
        }
    }
    names.into_iter().collect()
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// Append `@__svf_guard_roots` pointing at the crate's public entry
/// points. Returns the new text (unchanged when no candidates) and how
/// many entry points were rooted.
pub fn inject_root_globals(ll: &str, crate_root: &Path) -> (String, usize) {
    // Idempotency guard: never root twice.
    if ll.contains("@__svf_guard_roots ") {
        return (ll.to_string(), 0);
    }

    let pub_names = pub_fn_names(crate_root);
    if pub_names.is_empty() {
        return (ll.to_string(), 0);
    }
    // v0 encodes a path segment as `<decimal len><name>`.
    let needles: Vec<String> = pub_names
        .iter()
        .map(|name| format!("{}{}", name.chars().count(), name))
        .collect();

    let mut roots: Vec<String> = Vec::new();
    for line in ll.lines() {
        let trimmed = line.trim_start();
        if !trimmed.starts_with("define ") || trimmed.starts_with("define internal ") {
            continue;
        }
        let Some(name) = defined_symbol(trimmed) else {
            continue;
        };
        if name == "@main" || name == "@svf.main" {
            continue; // SABER already exempts main from the uncalled check
        }
        if needles.iter().any(|needle| name.contains(needle)) && !roots.contains(&name) {
            roots.push(name);
        }
    }

    if roots.is_empty() {
        return (ll.to_string(), 0);
    }
    roots.sort();

    let elements = roots
        .iter()
        .map(|name| format!("ptr {name}"))
        .collect::<Vec<_>>()
        .join(", ");
    let global = format!(
        "@__svf_guard_roots = internal constant [{n} x ptr] [{elements}]\n",
        n = roots.len()
    );

    let mut out = ll.to_string();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&global);
    (out, roots.len())
}

/// The `@symbol` a `define … @symbol(` line introduces.
fn defined_symbol(define_line: &str) -> Option<String> {
    let at = define_line.find('@')?;
    let rest = &define_line[at..];
    let end = rest.find('(').unwrap_or(rest.len());
    let name = &rest[..end];
    if name.len() <= 1 {
        return None;
    }
    Some(name.to_string())
}

use std::path::PathBuf;

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixture crate root: `pub fn scaled_sum` + private `fn helper`.
    fn fixture(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("svf-guard-roots-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(
            dir.join("src/lib.rs"),
            "pub fn scaled_sum(x: i32) -> i32 { helper(x) }\nfn helper(x: i32) -> i32 { x }\n",
        )
        .unwrap();
        dir
    }

    #[test]
    fn roots_only_pub_fn_symbols() {
        let dir = fixture("pubonly");
        let len = "scaled_sum".len();
        let ll = format!(
            r#"define ptr @_RNvCse0KlgXqJQrt_25case_02_early_return_leak{len}scaled_sum(i64 %x) {{
  ret ptr null
}}
define ptr @_RNvCse0KlgXqJQrt_25case_02_early_return_leak6helper(i64 %x) {{
  ret ptr null
}}
define void @_RNvCs1abc123_5gimli6helper() {{
  ret void
}}
define i32 @main() {{
  ret i32 0
}}
"#,
            len = len
        );
        let (out, count) = inject_root_globals(&ll, &dir);
        let roots_line = out
            .lines()
            .find(|l| l.starts_with("@__svf_guard_roots"))
            .expect("roots global emitted");
        assert_eq!(count, 1, "only the public entry is rooted: {roots_line}");
        assert!(roots_line.contains("10scaled_sum]"), "{roots_line}");
        assert!(!roots_line.contains("6helper"), "private + foreign skipped: {roots_line}");
        assert!(!roots_line.contains("@main"), "main skipped");
        // All definitions survive; only the roots list is selective.
        assert!(out.contains("define ptr @_RNvCse0KlgXqJQrt_25case_02_early_return_leak6helper"));
        let _ = fs::remove_dir_all(&dir);
    }

    use std::fs;

    #[test]
    fn private_helpers_never_get_rooted_case_12_regression() {
        // case_12's FP came from rooting a closure inside PRIVATE
        // `try_new` (its symbol mentions the crate via type backrefs).
        let dir = fixture("privonly");
        let ll = r#"define void @_RNvMNtCs5IUTrXw1Kua_33case_12_safe_unsafe_encapsulation6Buffer7try_new0EB1m_() {
  ret void
}
define void @_RINvMNtCsgxBkk5gSRhY_4core6optionINtB3_6OptionINtNtNtB5_3ptr8non_null7NonNullhEE3mapNtCs5IUTrXw1Kua_33case_12_safe_unsafe_encapsulation6BufferNCNvMB1m_B1k_7try_new0EB1m_() {
  ret void
}
"#;
        // Neither symbol corresponds to a `pub fn` name in the fixture
        // (`scaled_sum` is the only public one, absent here) → no roots.
        let (out, count) = inject_root_globals(ll, &dir);
        assert_eq!(count, 0, "no pub fn symbols present: {out}");
        assert_eq!(out, ll);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_candidates_leaves_text_identical() {
        let dir = fixture("empty-ll");
        let ll = "define i32 @main() {\n  ret i32 0\n}\n";
        let (out, count) = inject_root_globals(ll, &dir);
        assert_eq!(count, 0);
        assert_eq!(out, ll);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn injection_is_idempotent() {
        let dir = fixture("idem");
        let ll = "define ptr @_RNvCsX_10scaled_sum() {\n  ret ptr null\n}\n";
        let (once, n1) = inject_root_globals(ll, &dir);
        let (twice, n2) = inject_root_globals(&once, &dir);
        assert_eq!((n1, n2), (1, 0));
        assert_eq!(once, twice);
        assert_eq!(once.matches("@__svf_guard_roots =").count(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn output_is_deterministic() {
        let dir = fixture("determinism");
        let ll = "define ptr @_RNvCsX_10scaled_sum() {\n  ret ptr null\n}\n";
        let a = inject_root_globals(ll, &dir);
        let b = inject_root_globals(ll, &dir);
        assert_eq!(a, b);
        let _ = fs::remove_dir_all(&dir);
    }
}
