//! case_10_vec_set_len_oob — `Vec::set_len` past the initialized region
//! on a partial-failure path.
//!
//! The decoder allocates a single four-row chunk for a table whose header
//! claims eight rows. On the partial-failure path only two rows are ever
//! initialized, yet `set_len` is still called with the header's claimed
//! length — a length beyond both the initialized region *and* the vector's
//! capacity. Indexing the vector afterwards passes the bounds check
//! against the inflated `len` while the computed address runs past the end
//! of the backing heap object (index 6 of a four-slot, 32-byte
//! allocation), which the `ae -overflow` detector reports as an
//! out-of-bounds access.

/// Decodes a table into its four-row backing chunk.
///
/// When `partial` is true, decoding stops after two rows (the
/// partial-failure path) but the length is still taken from the header's
/// claimed eight rows: `len` (8) exceeds `capacity` (4), and the
/// write/read at index 6 lands beyond the backing heap object.
pub fn load_table(partial: bool) -> u64 {
    const CHUNK_ROWS: usize = 4;
    const HEADER_ROWS: usize = 8;

    let mut rows: Vec<u64> = Vec::with_capacity(CHUNK_ROWS);
    rows.push(10);
    rows.push(11);

    if partial {
        // Partial-failure path: decoding stopped after two of the
        // header's eight rows, yet the length is trusted from the header.
        //
        // BUG (deliberate): the safety claim for `set_len` is false — the
        // new length exceeds both the initialized region (2 rows) and the
        // capacity (4 rows).
        unsafe { rows.set_len(HEADER_ROWS) };
        // Bounds check passes against the inflated len (6 < 8), but the
        // address is past the four-slot allocation → out of bounds.
        rows[6] = 0xDEAD;
        // The matching read, also past the allocation.
        rows[6]
    } else {
        rows.push(12);
        rows.push(13);
        rows[0] + rows[3]
    }
}
