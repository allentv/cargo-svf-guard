//! case_02_early_return_leak — a manually allocated buffer stranded by a
//! `?` early return on the error path.
//!
//! The buffer comes from `alloc::alloc::alloc` (renamed to `malloc` by the
//! extraction pass) and is released with `alloc::alloc::dealloc` (renamed
//! to `free`) only on the success path. When the trailing `checked_scale`
//! validation fails, `?` returns before the `dealloc`, so that path never
//! frees the allocation — a leak `cargo clippy` cannot see because every
//! individual step is safe, idiomatic Rust.
//!
//! Detector: UNSW SABER `-leak`.

use std::alloc::{alloc, dealloc, Layout};

/// Fails for sums too large to scale — the trigger for the early return.
fn checked_scale(value: u64) -> Result<u64, &'static str> {
    const LIMIT: u64 = u64::MAX / 4;
    if value > LIMIT {
        Err("sum too large to scale")
    } else {
        Ok(value * 4)
    }
}

/// Allocates `count` `u64`s, fills and sums them, then scales the total.
///
/// The success path deallocates the buffer before returning. If
/// `checked_scale` rejects the sum, the `?` returns early and the buffer
/// is never freed — SABER reports the allocation as leaked on that edge.
pub fn scaled_sum(count: usize) -> Result<u64, &'static str> {
    let layout = Layout::array::<u64>(count).map_err(|_| "count overflows layout")?;
    if layout.size() == 0 {
        return Err("count must be non-zero");
    }
    // SAFETY: `layout` is freshly validated above and `buffer` is checked
    // for allocation failure before any access.
    unsafe {
        let buffer = alloc(layout);
        if buffer.is_null() {
            return Err("allocation failed");
        }
        let words = buffer as *mut u64;
        let mut total = 0_u64;
        for i in 0..count {
            let value = (i as u64) % 7 + 1;
            words.add(i).write(value);
            total += value;
        }
        // Early return on `Err`: `buffer` is never deallocated → leak.
        let scaled = checked_scale(total)?;
        // Success path: the one and only free.
        dealloc(buffer, layout);
        Ok(scaled)
    }
}