//! Stable rule identifiers emitted by every backend.
//!
//! Rule IDs are the join key between a diagnostic and the explanatory trace
//! returned by `cargo-svf-guard mcp` → `explain_value_flow`.

/// Use-after-free: a pointer is dereferenced along some value-flow path after
/// its allocation was freed (reconstructed `Box::into_raw`, aliasing frees).
pub const UAF: &str = "SVF-UAF-001";

/// Leak: allocation never freed on at least one path (full or partial leak).
pub const LEAK: &str = "SVF-LEAK-002";

/// Double free: the same allocation reaches a deallocation site twice.
pub const DOUBLE_FREE: &str = "SVF-DBL-FREE-003";

/// Resource leak: `fopen`-style file descriptor not closed on some path.
pub const FILE_LEAK: &str = "SVF-FILE-004";

/// Null pointer dereference (wpa null-deref checker).
pub const NULL_DEREF: &str = "SVF-NULL-DEREF-005";

/// Unsafe aliasing: one allocation reachable through conflicting mutable
/// aliases (wpa alias checkers / rupta points-to disagreement).
pub const ALIASING: &str = "SVF-ALIAS-006";

/// Out-of-bounds memory access (wpa/AE buffer-overflow checker).
pub const BUFFER_OVERFLOW: &str = "SVF-BUF-007";

/// Every rule ID known to the schemas, sorted. Useful for validation.
pub const ALL: &[&str] = &[
    UAF,
    LEAK,
    DOUBLE_FREE,
    FILE_LEAK,
    NULL_DEREF,
    ALIASING,
    BUFFER_OVERFLOW,
];

/// True if `rule_id` is a well-formed, registered rule identifier.
pub fn is_known(rule_id: &str) -> bool {
    ALL.contains(&rule_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_rule_ids_are_unique_and_well_formed() {
        let mut seen = std::collections::HashSet::new();
        for id in ALL {
            assert!(seen.insert(*id), "duplicate rule id {id}");
            assert!(
                id.starts_with("SVF-") && id.len() > "SVF-".len(),
                "malformed rule id {id}"
            );
            assert!(is_known(id));
        }
    }

    #[test]
    fn unknown_rule_id_is_rejected() {
        assert!(!is_known("SVF-NOPE-999"));
        assert!(!is_known(""));
    }
}
