//! case_03_slice_alias_mut — two overlapping `&mut` slices carved out of
//! one allocation, where the second slice runs past the end of the
//! backing buffer.
//!
//! The helper builds both slices from a raw pointer plus an offset with
//! `slice::from_raw_parts_mut` and never checks that `offset + len` fits
//! inside the original allocation. The caller writes through the tail
//! slice; because the tail starts inside the buffer and is as long as the
//! whole buffer, its final store lands one element past the heap object —
//! an out-of-bounds write `cargo clippy` accepts because each operation
//! is individually sanctioned `unsafe`.
//!
//! Detector: SVF abstract execution (`ae -overflow`) buffer-overflow check.

/// Splits `base` into two overlapping mutable slices: `head` covers
/// `base[0..len]` while `tail` covers `base[offset..offset + len]`.
///
/// The tail extends beyond the allocation whenever `offset + len`
/// exceeds the caller's buffer length — nothing here checks that.
fn split_mut<'a>(base: *mut u32, offset: usize, len: usize) -> (&'a mut [u32], &'a mut [u32]) {
    unsafe {
        // SAFETY (violated when `offset + len` overruns the buffer): the
        // caller must guarantee both ranges are in bounds; this helper
        // takes that promise on faith.
        let head = std::slice::from_raw_parts_mut(base, len);
        let tail = std::slice::from_raw_parts_mut(base.add(offset), len);
        (head, tail)
    }
}

/// Writes one element through each aliasing slice, plus the last element
/// of the tail.
///
/// For any `offset >= 1` the store to `tail[len - 1]` lands at absolute
/// index `offset + len - 1` — outside `data` — an out-of-bounds write
/// through a slice that overlaps `head`.
pub fn write_overlapping(data: &mut [u32], offset: usize) {
    let len = data.len();
    let base = data.as_mut_ptr();
    let (head, tail) = split_mut(base, offset, len);
    head[0] = 0xDEAD_BEEF;
    tail[0] = 0xF00D_CAFE; // aliases `head[offset ..]`
    tail[len - 1] = 0xBAD5_0001; // absolute index `offset + len - 1`: past the end
}