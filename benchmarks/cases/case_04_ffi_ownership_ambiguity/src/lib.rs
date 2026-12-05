//! case_04_ffi_ownership_ambiguity — a buffer handed to a simulated C
//! callback that frees it while the Rust owner frees it again.
//!
//! `free_like` plays the role of foreign code: an `extern "C"` function
//! defined in this crate that calls libc-style `free` (declared in-crate,
//! so the call site is visible in the bitcode). The Rust side passes the
//! pointer of a `Vec` it still owns — ownership was never actually
//! transferred — and when the `Vec` drops at the end of the function the
//! same allocation is released a second time. Two free sites, one
//! allocation, ambiguous ownership.
//!
//! Detector: UNSW SABER `-dfree`.

extern "C" {
    fn free(p: *mut u8);
}

/// Simulated foreign callback: releases `ptr` the way C code would,
/// regardless of who else believes it owns the allocation.
extern "C" fn free_like(ptr: *mut u8) {
    unsafe {
        free(ptr);
    }
}

/// Allocates a heap buffer, hands it to the foreign callback (free #1),
/// then lets the still-owning `Vec` drop (free #2) over the same
/// allocation — a double free rooted in ambiguous ownership.
pub fn ambiguous_ownership(capacity: usize) -> usize {
    let mut buffer: Vec<u8> = vec![7_u8; capacity.max(1)];
    let raw = buffer.as_mut_ptr();
    free_like(raw); // free #1: the "C side" releases the buffer
    // `buffer` still believes it owns the allocation → free #2 on drop.
    buffer.len()
}