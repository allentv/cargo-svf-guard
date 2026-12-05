//! case_01_raw_ptr_uaf — `Box::into_raw` reconstructed twice across a
//! conditional branch.
//!
//! The same raw pointer is turned back into a `Box` once inside the `if`
//! (freeing the allocation when the block drops) and once unconditionally
//! afterwards. With `flag == true` the allocation is freed twice and the
//! second `from_raw` dereferences freed memory — a use-after-free that
//! `cargo check` and `cargo clippy` accept because every operation is
//! syntactically `unsafe`-legal and individually justified.

/// Returns `41` on the clean path; double-frees the boxed value when
/// `flag` is true.
pub fn read_double_reconstructed(flag: bool) -> i32 {
    let boxed = Box::new(41_i32);
    let raw = Box::into_raw(boxed);

    if flag {
        // First reconstruction: drops at the end of the block → free #1.
        drop(unsafe { Box::from_raw(raw) });
    }

    // Second reconstruction (taken on both paths): drops at return →
    // free #2 on the `flag == true` path, over memory freed above.
    let reclaimed = unsafe { Box::from_raw(raw) };
    *reclaimed
}
