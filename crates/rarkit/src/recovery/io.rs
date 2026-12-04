//! Positional reads, in the shapes the recovery paths want.

use crate::source::RangeSource;
use crate::{Error, ErrorKind, Result};

/// Fill `buf` from `offset`, looping over short reads. A source that ends
/// first is [`ErrorKind::Truncated`].
pub(crate) fn read_exact_at(src: &dyn RangeSource, offset: u64, buf: &mut [u8]) -> Result<()> {
    let got = read_at_most(src, offset, buf)?;
    if got < buf.len() {
        return Err(Error::new(ErrorKind::Truncated).with_offset(offset.saturating_add(got as u64)));
    }
    Ok(())
}

/// Fill as much of `buf` from `offset` as the source holds; the count.
///
/// A source that answers with more than it was given room for is held to
/// the room: its count is not believed past `buf` (API 2.1, no panic on
/// any behaviour of a caller's trait). An offset that would pass the top
/// of a `u64` is the source's end. Every `Err` stops the read, as API 3.1
/// says of `read_at`, `Interrupted` included.
pub(crate) fn read_at_most(src: &dyn RangeSource, offset: u64, buf: &mut [u8]) -> Result<usize> {
    let mut at = 0usize;
    while at < buf.len() {
        let Some(here) = offset.checked_add(at as u64) else {
            break;
        };
        let n = src
            .read_at(here, &mut buf[at..])
            .map_err(|e| Error::new(ErrorKind::Source(e)).with_offset(here))?;
        if n == 0 {
            break;
        }
        at += n.min(buf.len() - at);
    }
    Ok(at)
}

/// The source's FINAL length: its declaration, or, where it declares
/// none, the first offset at which `read_at` answers `Ok(0)`, which is
/// the one thing `Ok(0)` means (API 3.1).
///
/// `available()` is where the search starts and nothing more. It is a
/// hint, and a source still arriving shows less than it will hold: taken
/// as the length, it recorded a growing volume short and rebuilt it
/// without its tail. A source that blocks at its frontier makes this
/// wait, which is the blocking the trait allows.
///
/// The search reads one byte at a time: from `available()` it steps out
/// geometrically until a read finds the end, then halves the gap. A
/// complete source whose `available()` is its length costs two reads.
pub(crate) fn length(src: &dyn RangeSource) -> Result<u64> {
    if let Some(len) = src.len() {
        return Ok(len);
    }
    let holds = |at: u64| -> Result<bool> {
        let mut one = [0u8; 1];
        let n = src
            .read_at(at, &mut one)
            .map_err(|e| Error::new(ErrorKind::Source(e)).with_offset(at))?;
        Ok(n > 0)
    };
    // The end lies in `[from, past]`: every offset below `from` holds a
    // byte, and `past` does not.
    let mut from = 0u64;
    let mut probe = src.available();
    let mut past = loop {
        if !holds(probe)? {
            break probe;
        }
        if probe == u64::MAX {
            return Ok(u64::MAX);
        }
        from = probe + 1;
        probe = from.saturating_add(from.max(1 << 20));
    };
    if past > from {
        if holds(past - 1)? {
            return Ok(past);
        }
        past -= 1;
    }
    while from < past {
        let mid = from + (past - from) / 2;
        if holds(mid)? {
            from = mid + 1;
        } else {
            past = mid;
        }
    }
    Ok(from)
}
