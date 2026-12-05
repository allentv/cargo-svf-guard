//! case_12_safe_unsafe_encapsulation — a correctly encapsulated unsafe
//! buffer type (negative control, false-positive-free).
//!
//! `Buffer` owns a native allocation behind a `NonNull<u8>` + `len` pair.
//! Every operation is bounds-checked and all `unsafe` code stays inside
//! the type's private methods behind a safe public interface. Each public
//! function constructs the buffer, uses it, and drops it before returning
//! — on every path, including early returns — so each `malloc` pairs with
//! exactly one `free` and no access ever leaves the object. No allocation
//! escapes any public function. `cargo-svf-guard` must report **zero**
//! diagnostics for this crate: any leak, double free, or out-of-bounds
//! finding here is a false positive.

use std::ptr::NonNull;

extern "C" {
    fn malloc(n: usize) -> *mut u8;
    fn free(p: *mut u8);
}

/// A fixed-size byte buffer. Ownership never leaves the function that
/// constructed it; `Drop` frees the allocation exactly once.
pub struct Buffer {
    ptr: NonNull<u8>,
    len: usize,
}

impl Buffer {
    /// Allocates `len` bytes, zeroed. Private so no allocation can escape
    /// through this crate's public interface.
    fn try_new(len: usize) -> Option<Buffer> {
        let ptr = unsafe { malloc(len) };
        NonNull::new(ptr).map(|ptr| {
            unsafe { std::ptr::write_bytes(ptr.as_ptr(), 0, len) };
            Buffer { ptr, len }
        })
    }

    /// The whole buffer as a slice — safe because `len` always matches
    /// the allocation size established in `try_new`.
    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    /// Bounds-checked read: `None` when `index` is outside the buffer.
    pub fn get(&self, index: usize) -> Option<u8> {
        if index < self.len {
            Some(unsafe { *self.ptr.as_ptr().add(index) })
        } else {
            None
        }
    }

    /// Bounds-checked write: `false` when `index` is outside the buffer.
    pub fn set(&mut self, index: usize, value: u8) -> bool {
        if index < self.len {
            unsafe { *self.ptr.as_ptr().add(index) = value };
            true
        } else {
            false
        }
    }

    /// Fills the whole buffer — private, guarded by the `len` invariant.
    fn fill(&mut self, value: u8) {
        unsafe { std::ptr::write_bytes(self.ptr.as_ptr(), value, self.len) };
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        // Exactly one free per successful allocation, on every path.
        unsafe { free(self.ptr.as_ptr()) };
    }
}

/// Constructs a buffer, writes at `index`, reads it back, then drops the
/// buffer. The out-of-bounds branch returns early — `Drop` still runs, so
/// the allocation is freed on that path too.
pub fn store_and_load(index: usize, value: u8) -> Option<u8> {
    let mut buf = Buffer::try_new(64)?;
    if !buf.set(index, value) {
        // Early return: `buf` drops here → free.
        return None;
    }
    buf.get(index)
}

/// Fills a buffer of `len` bytes with `seed` and checksums it before the
/// buffer drops at end of scope — allocation and free both stay inside
/// this one function.
pub fn fill_and_checksum(len: usize, seed: u8) -> u8 {
    let mut buf = match Buffer::try_new(len) {
        Some(buf) => buf,
        // Allocation failed: nothing was obtained, nothing to free.
        None => return seed,
    };
    buf.fill(seed);
    buf.as_slice()
        .iter()
        .fold(0_u8, |acc, byte| acc.wrapping_add(*byte))
}
