//! case_05_manually_drop_double_free — `ManuallyDrop::take` plus an
//! explicit `ptr::drop_in_place` on the failure path, while the owning
//! struct's `Drop` still releases the same allocation.
//!
//! The buffer lives inside `ManuallyDrop` so the compiler will not drop
//! it automatically. When `settle` fails it takes the value out of the
//! wrapper and destroys it in place (free #1); the `Drop` impl — written
//! for the success path — then calls `ManuallyDrop::drop` over the
//! untouched slot (free #2), releasing the same heap buffer twice. Both
//! free sites are plain in-crate code.
//!
//! Detector: UNSW SABER `-dfree`.

use std::mem::ManuallyDrop;
use std::ptr;

/// Owns a settlement buffer that must be released exactly once.
pub struct Settlement {
    entries: ManuallyDrop<Vec<u64>>,
}

impl Settlement {
    /// Creates a settlement containing one seed entry.
    pub fn new(seed: u64) -> Self {
        Self {
            entries: ManuallyDrop::new(vec![seed]),
        }
    }

    /// Number of entries currently recorded.
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// Appends `entries` and settles the buffer.
    ///
    /// On the failure path the buffer is taken out of the wrapper and
    /// dropped in place before returning `Err` — free #1. The slot still
    /// holds the same bits, so the struct's own `Drop` frees it again.
    pub fn settle(&mut self, entries: &[u64], failed: bool) -> Result<usize, &'static str> {
        self.entries.extend_from_slice(entries);
        if failed {
            unsafe {
                // Free #1: take the value out and destroy it in place.
                let mut taken = ManuallyDrop::new(ManuallyDrop::take(&mut self.entries));
                ptr::drop_in_place(&mut *taken);
            }
            return Err("settlement failed after partial write");
        }
        Ok(self.entries.len())
    }
}

impl Drop for Settlement {
    fn drop(&mut self) {
        unsafe {
            // Free #2: the original value still believes it owns the buffer.
            ManuallyDrop::drop(&mut self.entries);
        }
    }
}