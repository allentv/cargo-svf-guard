//! Per-rule structural constraints — the actionable invariant an AI coding
//! agent must restore, expressed in Rust ownership terms with the exact
//! offending location, never in LLVM terms.

use svf_guard_core::{rules, SourceSpan};

/// Build the `structural_constraint` string for a rule.
///
/// `span` is the primary span of the diagnostic; when it is unknown the
/// constraint falls back to a generic location marker.
pub fn structural_constraint(rule_id: &str, span: Option<&SourceSpan>) -> String {
    let site = span
        .map(SourceSpan::location)
        .unwrap_or_else(|| "<unknown location>".to_string());

    match rule_id {
        rules::LEAK => format!(
            "Ensure the allocation at {site} is owned by exactly one RAII wrapper \
             (Box/Vec/CString/VecDeque, or a type whose Drop frees it) that is dropped \
             exactly once on every path — including early-return `?` error paths. Any \
             `into_raw`/manual pointer escape must be paired with a single \
             reconstruction-and-drop site; do not strand the pointer across branches."
        ),
        rules::DOUBLE_FREE => format!(
            "Route deallocation of the allocation at {site} through a single owner: \
             remove the duplicate free (manual `ptr::drop_in_place`, `Box::from_raw`, or a \
             Drop impl running on an error path) or neutralize the second one with \
             `ManuallyDrop`/`ptr::read` semantics so the underlying memory is released \
             exactly once."
        ),
        rules::FILE_LEAK => format!(
            "Bind the resource opened at {site} to a value with `Drop` (e.g. `std::fs::File` \
             or an RAII wrapper calling `fclose`) so it is closed exactly once on every \
             path, including error and early-return paths; never free a raw handle inside \
             a helper while `Drop` also frees it."
        ),
        rules::NULL_DEREF => format!(
            "Establish non-nullness before the dereference at {site}: propagate \
             `Option`/`Result` from allocation and lookup instead of assuming the pointer \
             is valid, and branch on failure before calling `as_ptr().read()`-style \
             unchecked accesses."
        ),
        rules::ALIASING => format!(
            "The allocation at {site} must be reachable through a single `&mut` owner: do \
             not derive two mutable views over overlapping raw ranges (pointer + offset) — \
             split them into non-overlapping slices first, and never move a raw-pointer \
             wrapper across a thread boundary without synchronization invariants."
        ),
        rules::BUFFER_OVERFLOW => format!(
            "Every access derived from the buffer at {site} must stay within its allocated \
             `Layout`: derive bounds from the slice length rather than raw pointer \
             arithmetic, and do not `set_len` beyond the region that was actually \
             initialized."
        ),
        _ => format!(
            "Restore the single-ownership invariant for the memory operation at {site}: one \
             owner, one free, no use after free, on all paths."
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constraint_mentions_the_exact_site() {
        let span = SourceSpan::point("src/lib.rs", 14, 9);
        let text = structural_constraint(rules::LEAK, Some(&span));
        assert!(text.contains("src/lib.rs:14:9"));
        assert!(text.contains("RAII"), "Rust-ownership language: {text}");
        assert!(!text.contains("LLVM"), "no IR jargon: {text}");
    }

    #[test]
    fn each_registered_rule_has_a_specific_constraint() {
        let span = SourceSpan::point("src/lib.rs", 3, 1);
        for rule in rules::ALL {
            let text = structural_constraint(rule, Some(&span));
            assert!(text.contains("src/lib.rs:3:1"));
            assert!(
                text.len() > 80,
                "rule {rule} needs an actionable constraint, got {text:?}"
            );
        }
    }

    #[test]
    fn unknown_rule_falls_back_without_panicking() {
        let text = structural_constraint("SVF-UNKNOWN-999", None);
        assert!(text.contains("<unknown location>"));
    }
}
