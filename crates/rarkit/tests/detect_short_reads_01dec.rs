//! `detect` answers from what a short read gave when that already decides
//! the first signature (spec F 3.1.2, API 3.1: a source may block at its
//! frontier). A source whose first read returns exactly one whole
//! signature at offset 0 is asked nothing more; a source whose bytes so
//! far are only a proper prefix of a signature is asked for the rest.
//!
//! The source here grows its frontier step by step, as a downloader does,
//! and logs every request. A request at or past the frontier is one a real
//! downloader would block on, and it is recorded as such.

use std::sync::Mutex;

use rarkit::{detect, Format, RangeSource};

/// A source that hands out bytes below a frontier which moves to the next
/// step after each request, and logs each request as (offset, length).
struct Frontier {
    data: Vec<u8>,
    /// Frontiers in order: the first request sees `steps[0]`, the next
    /// `steps[1]`, and the last step holds from then on.
    steps: Vec<usize>,
    log: Mutex<Vec<(u64, usize)>>,
}

impl Frontier {
    fn new(data: Vec<u8>, steps: &[usize]) -> Self {
        Frontier {
            data,
            steps: steps.to_vec(),
            log: Mutex::new(Vec::new()),
        }
    }
    fn log(&self) -> Vec<(u64, usize)> {
        self.log.lock().unwrap().clone()
    }
}

impl RangeSource for Frontier {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut log = self.log.lock().unwrap();
        let step = self.steps[log.len().min(self.steps.len() - 1)];
        log.push((offset, buf.len()));
        let edge = step.min(self.data.len());
        let at = offset as usize;
        if at >= edge {
            return Ok(0);
        }
        let n = buf.len().min(edge - at);
        buf[..n].copy_from_slice(&self.data[at..at + n]);
        Ok(n)
    }
    fn available(&self) -> u64 {
        self.steps[0].min(self.data.len()) as u64
    }
    fn len(&self) -> Option<u64> {
        None
    }
}

fn fixture(path: &str) -> Vec<u8> {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../");
    std::fs::read(format!("{root}{path}")).unwrap_or_else(|e| panic!("{path}: {e}"))
}

const RAR13: &str = "specs/vectors-F/evidence-06oct/rar5-container/rar13-base/x.rar";
const RAR4: &str = "crates/rarkit/tests/redirection/links4.rar";
const RAR5: &str = "crates/rarkit/tests/redirection/links5.rar";

/// Each whole signature at offset 0, delivered by a first read of exactly
/// its own length, is found from that one read, under `sfx_scan = 0` and
/// under the default search.
#[test]
fn a_whole_signature_in_the_first_short_read_needs_no_second() {
    for (path, len, format) in [
        (RAR13, 4, Format::Rar13),
        (RAR4, 7, Format::Rar4Family),
        (RAR5, 8, Format::Rar5),
    ] {
        for scan in [0, 1, rarkit::DEFAULT_SFX_SCAN] {
            // The frontier never moves: a second request would block.
            let src = Frontier::new(fixture(path), &[len]);
            let found = detect(&src, scan)
                .unwrap()
                .unwrap_or_else(|| panic!("{path} scan {scan}: not found"));
            assert_eq!((found.format, found.start), (format, 0), "{path}");
            let log = src.log();
            assert_eq!(log.len(), 1, "{path} scan {scan}: requests {log:?}");
            assert_eq!(log[0].0, 0, "{path}");
        }
    }
}

/// A RAR 1.3 signature at offset 1, the last offset it is a mark at, is
/// found from a first read that ends with it.
#[test]
fn a_rar13_signature_at_offset_one_is_found_from_one_short_read() {
    let mut data = vec![0x5a];
    data.extend_from_slice(&fixture(RAR13));
    let src = Frontier::new(data, &[5]);
    let found = detect(&src, 1).unwrap().unwrap();
    assert_eq!((found.format, found.start), (Format::Rar13, 1));
    assert_eq!(src.log().len(), 1, "{:?}", src.log());
}

/// The RAR 1.3 signature at offset 2 is no mark (spec F 3.1.2): with
/// nothing after it, the search ends with nothing found.
#[test]
fn a_rar13_signature_at_offset_two_is_not_a_mark() {
    let mut data = vec![0x5a, 0x5a];
    data.extend_from_slice(b"RE~^");
    let src = Frontier::new(data, &[usize::MAX]);
    assert_eq!(detect(&src, 64).unwrap(), None);
}

/// Bytes that are only a proper prefix of a signature are asked for, at
/// the offset where they stop, and the signature spanning the two reads is
/// found.
#[test]
fn a_true_prefix_still_asks_for_its_missing_bytes() {
    for (path, cut, format) in [
        (RAR5, 4, Format::Rar5),
        (RAR5, 6, Format::Rar5),
        (RAR5, 7, Format::Rar5),
        (RAR4, 4, Format::Rar4Family),
        (RAR4, 6, Format::Rar4Family),
        (RAR13, 1, Format::Rar13),
        (RAR13, 3, Format::Rar13),
    ] {
        let data = fixture(path);
        let whole = data.len();
        let src = Frontier::new(data, &[cut, whole]);
        let found = detect(&src, 0)
            .unwrap()
            .unwrap_or_else(|| panic!("{path} cut {cut}: not found"));
        assert_eq!((found.format, found.start), (format, 0), "{path} cut {cut}");
        let log = src.log();
        assert_eq!(log.len(), 2, "{path} cut {cut}: requests {log:?}");
        assert_eq!(log[1].0, cut as u64, "{path} cut {cut}: requests {log:?}");
    }
}

/// A prefix that the source ends on is not a signature.
#[test]
fn a_prefix_at_the_end_of_the_source_is_not_found() {
    for bytes in [&b"Rar!\x1a\x07"[..], b"RE~", b"R"] {
        let src = Frontier::new(bytes.to_vec(), &[usize::MAX]);
        assert_eq!(detect(&src, 64).unwrap(), None, "{bytes:?}");
    }
}

/// Signatures past offset 0 that arrive in pieces are found at their true
/// start, the first one winning, whatever size the reads come in.
#[test]
fn signatures_spanning_reads_are_found_first_match_first() {
    let mut data = vec![0x5a; 9000];
    data[4093..4101].copy_from_slice(b"Rar!\x1a\x07\x01\x00");
    data[6000..6007].copy_from_slice(b"Rar!\x1a\x07\x00");
    for step in [1usize, 3, 7, 8, 4095, 4096, 4097] {
        let steps: Vec<usize> = (1..=9000 / step + 1).map(|k| k * step).collect();
        let src = Frontier::new(data.clone(), &steps);
        let found = detect(&src, 8000).unwrap().unwrap();
        assert_eq!(
            (found.format, found.start),
            (Format::Rar5, 4093),
            "step {step}"
        );
        let reach = src
            .log()
            .iter()
            .filter(|r| r.1 > 0)
            .map(|r| r.0)
            .max()
            .unwrap();
        assert!(reach <= 4101, "step {step}: asked at {reach}");
    }
}
