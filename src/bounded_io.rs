//! Bounded input reading shared by the document lanes: read at most one byte
//! past a caller-supplied ceiling, so a pre-read can enforce the same limit the
//! engine lanes enforce without trusting a declared file size.

/// Read from `reader` into `buf` (which may already hold a prefix) until EOF
/// or one byte past `ceiling`. Returns the bytes and whether the input
/// exceeded `ceiling`. Uses bounded geometric growth capped at
/// `ceiling.saturating_add(1)` (never pre-allocating `ceiling` on small reads,
/// consuming existing spare capacity before growing, and snapping to
/// `ceiling + 1` once within one chunk so power-of-two ceilings avoid a final
/// full-buffer copy for the +1 overflow sentinel; returned capacity remains at
/// least any larger caller-supplied capacity and may include allocator rounding
/// from `try_reserve_exact`). Every reservation goes through fallible
/// `try_reserve_exact` (with a single-chunk fallback under tight address-space
/// limits) and never calls infallible `reserve`, so an allocation failure
/// surfaces as an `OutOfMemory` io error rather than an abort. The read is
/// self-limiting regardless of what the file's stat claimed. Callers guarantee
/// `buf.len() <= ceiling` on entry (the payload crate's prefix is always
/// <= its 64 KiB sniff prefix + 1, which is below any ceiling used here).
pub fn read_bounded_into<R: std::io::Read>(
    mut reader: R,
    mut buf: Vec<u8>,
    ceiling: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    const CHUNK: usize = 64 * 1024;
    let max_cap = ceiling.saturating_add(1);
    loop {
        let start = buf.len();
        if start > ceiling {
            return Ok((buf, true));
        }
        // `start <= ceiling`, so `max_cap >= start`. The only case where
        // `remaining == 0` is `ceiling == usize::MAX && start == usize::MAX`
        // (unreachable on any real address space, since a `Vec<u8>` cannot
        // exceed `isize::MAX`).
        let remaining = max_cap - start;
        if remaining == 0 {
            return Ok((buf, false));
        }
        // Reuse existing spare capacity first; grow only when the buffer is full.
        if start == buf.capacity() {
            let mut target_cap = buf.capacity().saturating_mul(2).max(CHUNK).min(max_cap);
            if max_cap - target_cap <= CHUNK {
                target_cap = max_cap;
            }
            let min_additional = std::cmp::min(CHUNK, remaining);
            buf.try_reserve_exact(target_cap - start)
                .or_else(|_| buf.try_reserve_exact(min_additional))
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::OutOfMemory,
                        "input too large to buffer",
                    )
                })?;
        }
        let spare = buf.capacity() - start;
        let want = std::cmp::min(CHUNK, std::cmp::min(remaining, spare));
        buf.resize(start + want, 0);
        let n = match reader.read(&mut buf[start..]) {
            Ok(n) => n,
            // Retry a signal that landed mid-read, for parity with the
            // `read_to_end` this loop replaced (CPython installs handlers
            // without SA_RESTART, so EINTR reaches us). Real io errors return.
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                buf.truncate(start);
                continue;
            }
            Err(e) => return Err(e),
        };
        buf.truncate(start + n);
        if n == 0 {
            return Ok((buf, false));
        }
    }
}
