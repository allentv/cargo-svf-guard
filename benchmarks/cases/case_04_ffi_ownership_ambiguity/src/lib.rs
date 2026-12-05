//! case_04_ffi_ownership_ambiguity — a buffer handed to a simulated C
//! callback that frees it while the Rust owner frees it again.
//!
//! `free_like` plays the role of foreign code: an `extern "C"` function
//! defined in this crate that calls libc-style `free` (declared in-crate,
//! so the call site is visible in the bitcode). The Rust side allocates
//! with `std::alloc::alloc` and passes the pointer along — ownership was
//! never actually transferred — yet the callback releases it (free #1)
//! while the still-owning Rust side releases it again (free #2). Two free
//! sites, one allocation, ambiguous ownership.
//!
//! The allocation and both frees are *direct* `std::alloc`/`extern "C"`
//! call sites in this crate's own bitcode, so every site is visible to
//! SABER without depending on std-internal generic instantiations.
//!
//! Detector: UNSW SABER `-dfree`.

use std::alloc::{alloc, dealloc, Layout};

extern "C" {
    fn free(p: *mut u8);
}

/// Simulated foreign callback: releases `ptr` the way C code would,
/// regardless of who else believes it owns the allocation.
extern "C" fn free_like(ptr: *mut u8) {
    // SAFETY: `ptr` comes from this crate's own `alloc` below and is not
    // freed until both the callback and the owner run.
    unsafe {
        free(ptr);
    }
}

/// Allocates a heap buffer, hands it to the foreign callback (free #1),
/// then deallocates it again as the still-owning Rust side (free #2) — a
/// double free rooted in ambiguous ownership.
pub fn ambiguous_ownership(capacity: usize) -> usize {
    let capacity = capacity.max(1);
    let layout = Layout::array::<u8>(capacity).expect("capacity fits a Layout");
    // SAFETY: `layout` has nonzero size, so `alloc` either returns a
    // usable block or null (checked immediately).
    let raw = unsafe { alloc(layout) };
    if raw.is_null() {
        return 0;
    }
    unsafe {
        // Populate one slot so the buffer is observably written.
        raw.write(7_u8);
    }
    // free #1: the "C side" releases the buffer it never owned.
    free_like(raw);
    // The Rust side still believes it owns the allocation → free #2.
    unsafe { dealloc(raw, layout) };
    capacity
}
