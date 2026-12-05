//! case_09_custom_drop_reentrancy — a resource freed by a helper method
//! and freed again by `Drop::drop`.
//!
//! `Backing::release` hands the native buffer to `free` but leaves the
//! raw pointer untouched. `Drop::drop` frees unconditionally on the
//! normal drop path, so after `release` has run the same address reaches
//! `free` a second time. The two frees live at two distinct in-crate call
//! sites (the helper and the `Drop` impl) over one allocation, which SABER
//! (`-dfree`) reports as a double free.

extern "C" {
    fn malloc(n: usize) -> *mut u8;
    fn free(p: *mut u8);
}

/// A native scratch buffer with an eager `release` helper.
pub struct Backing {
    ptr: *mut u8,
    cap: usize,
}

impl Backing {
    /// Allocates a zeroed buffer of `cap` bytes.
    pub fn new(cap: usize) -> Self {
        let ptr = unsafe { malloc(cap) };
        unsafe { std::ptr::write_bytes(ptr, 0, cap) };
        Self { ptr, cap }
    }

    /// Capacity of the buffer in bytes.
    pub fn cap(&self) -> usize {
        self.cap
    }

    /// Fills the whole buffer with `value`.
    pub fn stamp(&mut self, value: u8) {
        unsafe { std::ptr::write_bytes(self.ptr, value, self.cap) };
    }

    /// Frees the buffer early from this helper method.
    ///
    /// BUG: the pointer is neither nulled nor guarded, so `Drop::drop`
    /// will hand the same address to `free` again.
    pub fn release(&mut self) {
        unsafe { free(self.ptr) };
    }
}

impl Drop for Backing {
    fn drop(&mut self) {
        // BUG: unconditional second free whenever `release` already ran.
        unsafe { free(self.ptr) };
    }
}

/// Stamps the buffer, releases it through the helper, then lets `Drop`
/// run at end of scope: two free sites over one allocation — a double
/// free on the normal drop path.
pub fn release_then_drop() -> usize {
    let mut resource = Backing::new(32);
    resource.stamp(0xAA);
    let cap = resource.cap();
    resource.release();
    // `resource` drops here → `Drop::drop` frees the same pointer again.
    cap
}
