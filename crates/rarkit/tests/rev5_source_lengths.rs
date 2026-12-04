//! `rev5` against the `RangeSource` contract (API 3.1): `available()` is
//! a hint and never a length, a short positive read is retried, and
//! `Ok(0)` before a declared length is `ErrorKind::Truncated`.
//!
//! Two defects of the review of 11 Nov 2026, pinned here:
//!
//! - `create` took what a source of unknown length had made available as
//!   its final length, so a growing source was recorded short and a
//!   repair of it "succeeded" with its tail lost (item 4).
//! - a source that declared more than it delivered was hashed as the
//!   prefix it did deliver: `create` recorded that prefix's CRC32 under
//!   the declared size, and `matches` then accepted the short source
//!   (item 5).
//!
//! Width and memory: volumes of a few bytes, the default policy.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rarkit::checksum::crc32;
use rarkit::rev5::{self, DataVolume, RepairSet, RevInfo, RevOptions};
use rarkit::{ErrorKind, MemoryPolicy, RangeSource};

/// Bytes served with a stated `len`, `available` and per-read cap. A
/// `cut` stops the source early: `Ok(0)` from there on, whatever `len`
/// says. `grow` is what `available` becomes after the first read.
struct Source {
    bytes: Vec<u8>,
    len: Option<u64>,
    available: AtomicU64,
    grow: u64,
    cut: u64,
    per_read: usize,
}

impl Source {
    fn new(bytes: &[u8]) -> Source {
        Source {
            bytes: bytes.to_vec(),
            len: Some(bytes.len() as u64),
            available: AtomicU64::new(bytes.len() as u64),
            grow: bytes.len() as u64,
            cut: bytes.len() as u64,
            per_read: usize::MAX,
        }
    }
}

impl RangeSource for Source {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.available.fetch_max(self.grow, Ordering::SeqCst);
        if offset >= self.cut {
            return Ok(0);
        }
        let end = self.cut.min(self.bytes.len() as u64);
        let n = ((end - offset) as usize).min(buf.len()).min(self.per_read);
        buf[..n].copy_from_slice(&self.bytes[offset as usize..offset as usize + n]);
        Ok(n)
    }
    fn available(&self) -> u64 {
        self.available.load(Ordering::SeqCst)
    }
    fn len(&self) -> Option<u64> {
        self.len
    }
}

struct Shared(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Shared {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn create(data: Vec<Arc<dyn RangeSource>>) -> rarkit::Result<Vec<Vec<u8>>> {
    let mut rev: Vec<Vec<u8>> = Vec::new();
    rev5::create(
        &data,
        1,
        &RevOptions {
            memory: MemoryPolicy::default(),
        },
        &mut rev,
    )?;
    Ok(rev)
}

/// Rebuild volume 0 of a two-volume set from `rev`, with `second` as
/// volume 1: the report's two lists and the bytes written.
fn rebuild_first(rev: &[u8], second: &[u8]) -> (Vec<u32>, Vec<u32>, Vec<u8>) {
    let info: RevInfo = rev5::inspect(&rev).unwrap();
    let set = RepairSet {
        data: vec![
            None,
            Some(Arc::new(second.to_vec()) as Arc<dyn RangeSource>),
        ],
        recovery: vec![(&info, Arc::new(rev.to_vec()) as Arc<dyn RangeSource>)],
    };
    let written = Arc::new(Mutex::new(Vec::new()));
    let sink = written.clone();
    let report = rev5::repair(
        &set,
        &MemoryPolicy::default(),
        &mut |_| Ok(Box::new(Shared(sink.clone()))),
        &mut (),
    )
    .unwrap();
    let bytes = written.lock().unwrap().clone();
    (report.rebuilt, report.failed, bytes)
}

fn growing() -> Source {
    Source {
        len: None,
        available: AtomicU64::new(2),
        grow: 4,
        ..Source::new(b"ABCD")
    }
}

#[test]
fn a_growing_source_of_unknown_length_is_recorded_at_its_final_length() {
    let rev = create(vec![Arc::new(growing()), Arc::new(Source::new(b"xyz"))]).unwrap();
    let info = rev5::inspect(&rev[0].as_slice()).unwrap();
    assert_eq!(
        info.data_volumes[0],
        DataVolume {
            size: 4,
            crc32: crc32(b"ABCD")
        },
        "available() was taken for the length"
    );
    let (rebuilt, failed, bytes) = rebuild_first(&rev[0], b"xyz");
    assert_eq!((rebuilt, failed), (vec![0], vec![]));
    assert_eq!(bytes, b"ABCD");
}

#[test]
fn a_known_length_control_rebuilds_all_four_bytes() {
    let rev = create(vec![
        Arc::new(Source::new(b"ABCD")),
        Arc::new(Source::new(b"xyz")),
    ])
    .unwrap();
    let (rebuilt, failed, bytes) = rebuild_first(&rev[0], b"xyz");
    assert_eq!((rebuilt, failed), (vec![0], vec![]));
    assert_eq!(bytes, b"ABCD");
}

#[test]
fn an_unknown_length_source_with_nothing_available_yet_is_still_measured() {
    let quiet = Source {
        len: None,
        available: AtomicU64::new(0),
        grow: 0,
        per_read: 1,
        ..Source::new(b"ABCDEFGHIJ")
    };
    let rev = create(vec![Arc::new(quiet), Arc::new(Source::new(b"xyz"))]).unwrap();
    let info = rev5::inspect(&rev[0].as_slice()).unwrap();
    assert_eq!(info.data_volumes[0].size, 10);
    assert_eq!(info.data_volumes[0].crc32, crc32(b"ABCDEFGHIJ"));
}

/// Declares 8, delivers `ABCD` and then `Ok(0)`.
fn short() -> Source {
    Source {
        len: Some(8),
        cut: 4,
        ..Source::new(b"ABCDEFGH")
    }
}

fn assert_truncated<T: std::fmt::Debug>(result: rarkit::Result<T>) {
    match result {
        Err(e) => assert!(
            matches!(e.kind(), ErrorKind::Truncated),
            "wanted Truncated, got {:?}",
            e.kind()
        ),
        Ok(v) => panic!("wanted Truncated, got Ok({v:?})"),
    }
}

#[test]
fn create_refuses_a_source_that_ends_before_its_declared_length() {
    assert_truncated(create(vec![
        Arc::new(short()),
        Arc::new(Source::new(b"xyz")),
    ]));
}

#[test]
fn create_refuses_a_short_source_when_it_is_not_the_largest() {
    // Parity padding past a volume's true end is not bytes missing
    // inside it: here volume 1 is padded to 16 and declares 8.
    let big = Source::new(b"0123456789abcdef");
    assert_truncated(create(vec![Arc::new(big), Arc::new(short())]));
}

#[test]
fn matches_refuses_a_source_that_ends_before_its_declared_length() {
    let want = DataVolume {
        size: 8,
        crc32: crc32(b"ABCD"),
    };
    let src = short();
    let mut answers = rev5::matches(&[(&src, &want)], &MemoryPolicy::default());
    assert_truncated(answers.remove(0));
}

#[test]
fn short_positive_reads_are_retried_not_taken_for_an_end() {
    let trickle = Source {
        per_read: 1,
        ..Source::new(b"ABCDEFGH")
    };
    let rev = create(vec![Arc::new(trickle), Arc::new(Source::new(b"xyz"))]).unwrap();
    let info = rev5::inspect(&rev[0].as_slice()).unwrap();
    assert_eq!(info.data_volumes[0].crc32, crc32(b"ABCDEFGH"));
    let want = info.data_volumes[0];
    let trickle = Source {
        per_read: 1,
        ..Source::new(b"ABCDEFGH")
    };
    let answers = rev5::matches(&[(&trickle, &want)], &MemoryPolicy::default());
    assert!(*answers[0].as_ref().unwrap());
}

#[test]
fn matches_measures_an_unknown_length_source_rather_than_trusting_available() {
    let want = DataVolume {
        size: 2,
        crc32: crc32(b"AB"),
    };
    // Shows 2 available, but holds 4: it is not the 2-byte volume.
    let src = growing();
    let answers = rev5::matches(&[(&src, &want)], &MemoryPolicy::default());
    assert!(!*answers[0].as_ref().unwrap());
    let want = DataVolume {
        size: 4,
        crc32: crc32(b"ABCD"),
    };
    let src = growing();
    let answers = rev5::matches(&[(&src, &want)], &MemoryPolicy::default());
    assert!(*answers[0].as_ref().unwrap());
}
