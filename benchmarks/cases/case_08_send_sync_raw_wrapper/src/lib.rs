//! case_08_send_sync_raw_wrapper — an owning raw-pointer wrapper that
//! claims `Send + Sync` and clones by copying the pointer.
//!
//! `RawBuffer` wraps a single native heap allocation and is unsoundly
//! advertised as `Send + Sync`. Its hand-written `Clone` duplicates the
//! raw pointer with no refcount and no synchronization, so the original
//! and the clone can each be moved into a different thread. Both threads
//! own the same allocation; when each closure ends its buffer drops and
//! `Drop::drop` calls `free` — the second drop frees memory already freed
//! by the first. Both frees are visible in-crate (the single `free` site
//! in `Drop::drop` executes twice over one allocation), which SABER
//! (`-dfree`) reports as a double free.

extern "C" {
    fn malloc(n: usize) -> *mut u8;
    fn free(p: *mut u8);
}

/// An owning handle to one native heap buffer, unsoundly advertised as
/// `Send + Sync`.
pub struct RawBuffer {
    ptr: *mut u8,
    size: usize,
}

impl RawBuffer {
    /// Allocates a zeroed buffer of `size` bytes.
    pub fn new(size: usize) -> Self {
        let ptr = unsafe { malloc(size) };
        unsafe { std::ptr::write_bytes(ptr, 0, size) };
        Self { ptr, size }
    }

    /// Length of the buffer in bytes.
    pub fn size(&self) -> usize {
        self.size
    }

    /// Writes `value` at `index`, panicking when out of bounds.
    pub fn write(&mut self, index: usize, value: u8) {
        assert!(index < self.size);
        unsafe { *self.ptr.add(index) = value; }
    }

    /// Reads the byte at `index`, panicking when out of bounds.
    pub fn read(&self, index: usize) -> u8 {
        assert!(index < self.size);
        unsafe { *self.ptr.add(index) }
    }
}

impl Clone for RawBuffer {
    fn clone(&self) -> Self {
        // BUG: a bitwise copy of the pointer — no refcount, no lock, no
        // second allocation. Both copies will drop independently.
        Self {
            ptr: self.ptr,
            size: self.size,
        }
    }
}

impl Drop for RawBuffer {
    fn drop(&mut self) {
        // Executes once per copy: two copies → two frees of one
        // allocation.
        unsafe { free(self.ptr); }
    }
}

// BUG: these marker impls are unjustified; nothing makes concurrent use —
// or, crucially, concurrent drop — of duplicated raw pointers safe.
unsafe impl Send for RawBuffer {}
unsafe impl Sync for RawBuffer {}

/// Moves the original buffer and its clone into two threads; both closures
/// drop their handle when they finish, freeing the same allocation twice.
pub fn racing_drops() {
    let original = RawBuffer::new(64);
    let copy = original.clone();

    let first = std::thread::spawn(move || {
        let mut buf = original;
        buf.write(0, 0x11);
        // `buf` drops here → free #1.
    });
    let second = std::thread::spawn(move || {
        let mut buf = copy;
        buf.write(1, 0x22);
        // `buf` drops here → free #2, over the already-freed allocation.
    });
    first.join().unwrap();
    second.join().unwrap();
}
