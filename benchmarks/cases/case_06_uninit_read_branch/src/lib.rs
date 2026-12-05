//! case_06_uninit_read_branch — a `MaybeUninit` slot initialized in one
//! match arm and read back through `assume_init_read` in a different arm.
//!
//! Rust's type system only sees a safe `MaybeUninit::write` in the first
//! arm and a syntactically justified `assume_init_read` in the second; the
//! fact that the second arm never wrote the slot lives in the program
//! logic. When that arm runs, the read yields an indeterminate `*mut u8`,
//! and the store below dereferences a possibly-null pointer.
//!
//! Detector: SVF abstract execution (`ae -null-deref`) check.

use std::mem::MaybeUninit;

/// Where the buffer pointer is supposed to come from.
pub enum Source {
    /// Initialize the cache slot, then read it back.
    Provided(*mut u8),
    /// Read the cache slot without ever initializing it.
    Uninitialized,
}

/// Resolves a pointer through the `cached` slot and writes one byte
/// through it.
///
/// `Source::Provided` initializes the slot first; `Source::Uninitialized`
/// reads the untouched slot, so the resulting pointer is indeterminate
/// and the store may dereference null.
pub fn write_via(source: Source) {
    let mut cached: MaybeUninit<*mut u8> = MaybeUninit::uninit();
    let resolved: *mut u8 = match source {
        Source::Provided(base) => {
            cached.write(base); // the only initialization of `cached`
            unsafe {
                // SAFETY: `cached` was just initialized above.
                cached.assume_init()
            }
        }
        Source::Uninitialized => unsafe {
            // SAFETY (violated): this arm never wrote `cached`.
            cached.assume_init_read()
        },
    };
    unsafe {
        // SAFETY (violated): `resolved` may be null or indeterminate.
        resolved.write(0xAB);
    }
}