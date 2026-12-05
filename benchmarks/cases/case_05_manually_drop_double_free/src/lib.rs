//! case_05_manually_drop_double_free — `ManuallyDrop::take` plus an
//! explicit in-place deallocation on the failure path, while the owning
//! struct's `Drop` still releases the same allocation.
//!
//! The heap buffer lives inside `ManuallyDrop` so the compiler will not
//! drop it automatically. When `settle` fails it takes the value out of
//! the wrapper and deallocates the buffer in place (free #1); the slot
//! still holds the same pointer bits, so the struct's own `Drop` runs the
//! buffer's destructor over them again (free #2). The allocation and both
//! frees are *direct* `std::alloc::{alloc,dealloc}` call sites in this
//! crate's own bitcode — every site is visible to SABER without depending
//! on std-internal generic instantiations.
//!
//! Detector: UNSW SABER value-flow pair checkers (`-dfree`/`-leak`);
//! observed report is `SVF-LEAK-002` — SABER's slice sees the stale-slot
//! re-free as a path that never reaches a clean free.

use std::alloc::{alloc, dealloc, Layout};
use std::mem::ManuallyDrop;
use std::ptr::NonNull;

/// Owns a settlement buffer that must be released exactly once.
pub struct Settlement {
    entries: ManuallyDrop<Entries>,
}

/// Heap-backed entry buffer with RAII release semantics.
struct Entries {
    ptr: NonNull<u8>,
    layout: Layout,
    len: usize,
}

impl Entries {
    /// Allocates one `u64` slot seeded with `seed`.
    fn with_seed(seed: u64) -> Self {
        let layout = Layout::array::<u64>(1).expect("one u64 fits a Layout");
        // SAFETY: `layout` has nonzero size; null is treated as OOM.
        let ptr = unsafe { alloc(layout) };
        let ptr = NonNull::new(ptr).expect("allocation succeeds or aborts");
        unsafe {
            // SAFETY: `ptr` is a fresh, correctly aligned block of
            // exactly one u64.
            ptr.as_ptr().cast::<u64>().write(seed);
        }
        Entries {
            ptr,
            layout,
            len: 1,
        }
    }
}

impl Drop for Entries {
    fn drop(&mut self) {
        // Part of free #2: reached via `ManuallyDrop::drop` from
        // `Settlement`'s `Drop` impl over the stale slot.
        //
        // SAFETY: the pointer was produced by `alloc` with this layout
        // and is freed exactly once on this path.
        unsafe { dealloc(self.ptr.as_ptr(), self.layout) };
    }
}

impl Settlement {
    /// Creates a settlement containing one seed entry.
    pub fn new(seed: u64) -> Self {
        Self {
            entries: ManuallyDrop::new(Entries::with_seed(seed)),
        }
    }

    /// Number of entries currently recorded.
    pub fn entry_count(&self) -> usize {
        self.entries.len
    }

    /// Attempts to settle the pending batch.
    ///
    /// On the failure path the buffer is taken out of the wrapper and
    /// deallocated in place before returning `Err` — free #1. The slot
    /// still holds the same pointer bits, so the struct's own `Drop`
    /// releases the same allocation again.
    pub fn settle(&mut self, _entries: &[u64], failed: bool) -> Result<usize, &'static str> {
        if failed {
            unsafe {
                // Move the buffer out of the slot; the slot keeps stale
                // bits (this is the bug: ownership is silently duplicated).
                let taken = ManuallyDrop::new(ManuallyDrop::take(&mut self.entries));
                // Free #1: destroy the taken buffer in place.
                //
                // SAFETY: pointer + layout come from the moved-out value;
                // the `ManuallyDrop` wrapper suppresses its destructor.
                dealloc(taken.ptr.as_ptr(), taken.layout);
            }
            return Err("settlement failed after partial write");
        }
        Ok(self.entries.len)
    }
}

impl Drop for Settlement {
    fn drop(&mut self) {
        unsafe {
            // Free #2: the original value still believes it owns the
            // buffer and destructs it a second time.
            ManuallyDrop::drop(&mut self.entries);
        }
    }
}
