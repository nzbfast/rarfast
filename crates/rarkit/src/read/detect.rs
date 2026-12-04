//! Detection: which generation a source holds, and where the archive starts
//! behind a self-extracting stub (spec F 3.1).

use crate::error::Result;
use crate::read::cursor::MIN_READ;
use crate::read::{Format, Found};
use crate::source::RangeSource;

/// RAR 1.3 and 1.4.
pub(crate) const SIG_RAR13: &[u8] = b"RE~^";
/// RAR 1.5, 2.0 and the RAR 4 family.
pub(crate) const SIG_RAR4: &[u8] = b"Rar!\x1a\x07\x00";
/// RAR 5.
pub(crate) const SIG_RAR5: &[u8] = b"Rar!\x1a\x07\x01\x00";

/// The longest signature, and so how far past the scan window a match may
/// still begin.
pub(crate) const MAX_SIG: usize = 8;

/// The last offset at which the RAR 1.3 signature is a mark (spec F
/// 3.1.2): the reference reads such an archive at offset 0 and at offset
/// 1 and nowhere else, and four bytes of text are too weak to search for.
const RAR13_LAST_START: u64 = 1;

/// What the bytes at one start say, from what has arrived of them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Verdict {
    /// A whole signature is present: the generation it announces.
    Found(Format),
    /// Every signature is already excluded by a byte that differs.
    Absent,
    /// The bytes so far are a proper prefix of a signature that may still
    /// begin here, so the answer waits for more of them.
    Open,
}

/// The verdict on a start `offset` into the source, `bytes` being every
/// byte that has arrived from there on.
///
/// The three signatures exclude one another once whole: the RAR 4 and
/// RAR 5 forms share their first six bytes and differ at the seventh (0
/// for RAR 4, 1 for RAR 5), and the RAR 1.3 form differs from both at its
/// second byte. So a whole signature is an answer the moment its last byte
/// arrives, whatever follows, and neither `Rar!` form is a prefix of the
/// other. A start whose bytes are a proper prefix of a signature that may
/// still begin there is open, and only that.
fn verdict_at(bytes: &[u8], offset: u64) -> Verdict {
    let mut open = false;
    for (sig, format) in [
        (SIG_RAR5, Format::Rar5),
        (SIG_RAR4, Format::Rar4Family),
        (SIG_RAR13, Format::Rar13),
    ] {
        if format == Format::Rar13 && offset > RAR13_LAST_START {
            continue;
        }
        if bytes.len() >= sig.len() {
            if bytes.starts_with(sig) {
                return Verdict::Found(format);
            }
        } else if sig.starts_with(bytes) {
            open = true;
        }
    }
    if open {
        Verdict::Open
    } else {
        Verdict::Absent
    }
}

/// How many bytes of the signature at `start` were matched.
pub(crate) fn signature_len(format: Format) -> u64 {
    match format {
        Format::Rar5 => SIG_RAR5.len() as u64,
        Format::Rar13 => SIG_RAR13.len() as u64,
        _ => SIG_RAR4.len() as u64,
    }
}

/// The first `Rar!` signature at or after offset 0, or the RAR 1.3
/// signature at offset 0 or 1, reading at most `sfx_scan` bytes plus one
/// signature. Allocates nothing beyond one stack
/// buffer. `Ok(None)` means no signature in range; it is not an error.
///
/// `sfx_scan == 0` means the archive starts at byte 0 and no search is made.
/// The FIRST signature wins even when the archive behind it does not parse
/// (spec F 3.1.3): a reader that rescans on a parse failure finds a
/// different archive from the reference in exactly the cases where a
/// producer is trying to make two readers disagree.
pub(crate) fn detect_in(src: &dyn RangeSource, sfx_scan: u64) -> Result<Option<Found>> {
    let mut buf = [0u8; MIN_READ + MAX_SIG];
    // The furthest byte the search may read: a signature starting at
    // `sfx_scan` ends here (API 5.1, spec F 3.1.2).
    let limit = sfx_scan.saturating_add(MAX_SIG as u64);
    // Source offset of `buf[0]`, how many bytes of `buf` are valid, and
    // how many starts at its front were already tested and failed.
    let mut base = 0u64;
    let mut have = 0usize;
    let mut tested = 0usize;
    loop {
        let from = base + have as u64;
        let room = (buf.len() - have).min(usize::try_from(limit - from).unwrap_or(usize::MAX));
        // ONE read, and the answer taken from what it gave. A source may
        // block at its frontier (SPEC-API 3.1), and filling the whole
        // window first waited there for bytes far past the signature: a
        // downloader's archive whose first member had arrived whole was
        // not opened until the bytes after it came (bug sweep 18 Nov item
        // 9; API 3.1: the engine never waits for a volume's trailing
        // records before starting on its first member). A source that
        // answers in full reads exactly as before.
        let got = read_some(src, from, &mut buf[have..have + room])?;
        // Either the source ended or the bound was reached; neither has a
        // next window.
        let at_end = got == 0 || from + got as u64 == limit;
        have += got;
        // Every start is judged on what has arrived. A start whose bytes
        // already hold a whole signature, or already rule every signature
        // out, is decided now; only a start whose bytes are a proper
        // prefix of a signature waits, and because the FIRST signature
        // wins, nothing after it is reported before it is decided. So a
        // source that answers a first short read with exactly one whole
        // signature is not asked for more (bug sweep 1 Dec, reader item
        // 1): only a start within the last seven bytes can be open, and
        // only when its bytes are a true prefix.
        let mut open = None;
        for at in tested..have {
            if base + at as u64 > sfx_scan {
                return Ok(None);
            }
            match verdict_at(&buf[at..have], base + at as u64) {
                Verdict::Found(format) => {
                    return Ok(Some(Found {
                        format,
                        start: base + at as u64,
                    }))
                }
                Verdict::Absent => {}
                // No next window: the bytes never come, and a signature
                // starting at or before `sfx_scan` ends within `limit`,
                // so one cut short by the bound cannot begin in range.
                Verdict::Open if at_end => {}
                Verdict::Open => {
                    open = Some(at);
                    break;
                }
            }
        }
        if at_end {
            return Ok(None);
        }
        // Eight bytes decide any start, so the first open one lies within
        // the last seven and the window keeps room for a full read.
        tested = open.unwrap_or(have);
        if have == buf.len() {
            buf.copy_within(tested..have, 0);
            base += tested as u64;
            have -= tested;
            tested = 0;
            if base > sfx_scan {
                return Ok(None);
            }
        }
    }
}

/// One read of `buf` at `at`, with the errors
/// [`read_upto_at`](crate::read::cursor::read_upto_at) gives: a
/// read the system interrupted is asked again, and a count past what was
/// asked is held to it.
fn read_some(src: &dyn RangeSource, at: u64, buf: &mut [u8]) -> Result<usize> {
    crate::read::cursor::read_some_at(src, at, buf)
        .map_err(|e| crate::error::Error::new(crate::error::ErrorKind::Source(e)).with_offset(at))
}
