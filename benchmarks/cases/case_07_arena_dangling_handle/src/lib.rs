//! case_07_arena_dangling_handle — a slab handle captured before the
//! arena's backing buffer is reallocated.
//!
//! `Arena::reserve` hands back a `Handle` storing a raw pointer into the
//! backing `Vec<u8>` plus the extent (in bytes) of the reserved run. Both
//! are captured once and never refreshed. `Arena::grow` then reserves far
//! more capacity, forcing `Vec` to allocate a fresh, larger buffer and
//! free the old one — leaving the outstanding handle pointing at the freed
//! storage. `Handle::write` validates the offset against the *stale*
//! extent and writes through the dangling pointer, producing an access
//! outside the current backing allocation that the `ae -overflow`
//! detector reports as an out-of-bounds access.

/// A growable byte arena whose slab handles can outlive reallocations.
pub struct Arena {
    buf: Vec<u8>,
}

/// A handle into the arena: a raw pointer plus the extent of the reserved
/// run, both captured at reservation time and never updated when the
/// arena grows.
pub struct Handle {
    base: *mut u8,
    extent: usize,
}

impl Arena {
    /// Creates an arena with `initial` bytes of backing capacity.
    pub fn with_capacity(initial: usize) -> Self {
        Self {
            buf: Vec::with_capacity(initial),
        }
    }

    /// Reserves `slots` bytes in the backing buffer and hands out a handle
    /// pointing at the freshly reserved run.
    pub fn reserve(&mut self, slots: usize) -> Handle {
        let start = self.buf.len();
        self.buf.resize(start + slots, 0);
        let base = unsafe { self.buf.as_mut_ptr().add(start) };
        Handle {
            base,
            extent: slots,
        }
    }

    /// Grows the backing store far past its current capacity, forcing a
    /// reallocation that frees the buffer any outstanding handle points
    /// into.
    pub fn grow(&mut self) {
        self.buf.reserve(64);
    }
}

impl Handle {
    /// Writes `value` at `offset` bytes into the reserved run.
    ///
    /// BUG: the offset is checked against the extent captured when the
    /// handle was reserved. After `Arena::grow` reallocated the backing
    /// buffer, this address lies outside (in freed storage relative to)
    /// the current backing allocation.
    pub fn write(&self, offset: usize, value: u8) {
        if offset < self.extent {
            unsafe { *self.base.add(offset) = value; }
        }
    }

    /// Reads the byte at `offset` bytes into the reserved run, using the
    /// same stale-extent check as `write`.
    pub fn read(&self, offset: usize) -> u8 {
        if offset < self.extent {
            unsafe { *self.base.add(offset) }
        } else {
            0
        }
    }
}

/// Reserves a run, grows the arena (reallocating the backing buffer), then
/// reads and writes through the now-dangling handle — an out-of-bounds
/// access relative to the current backing allocation.
pub fn stale_handle_write() -> u8 {
    let mut arena = Arena::with_capacity(8);
    let handle = arena.reserve(4);
    arena.grow();
    handle.write(3, 0xBE);
    handle.read(3)
}
