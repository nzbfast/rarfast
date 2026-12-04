//! A rewrite and the source it reads: a failing `RangeSource` is
//! `ErrorKind::Source` (spec API 3.1 and 6), never the caller's own
//! `Caller`; an interrupted read is retried; and a read that fails while
//! the rewrite is still planning stops it before a byte of output.
//!
//! Width and memory: archives of a few KiB, a rewrite on the calling
//! thread, the default memory policy.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use rarkit::{
    edit, Archive, ErrorKind, MemberSpec, Payload, RangeSource, ReadOptions, WriteFormat,
    WriteMethod, WriteOptions, Writer,
};

fn archive(format: WriteFormat) -> Vec<u8> {
    let mut writer = Writer::new(WriteOptions {
        format,
        method: WriteMethod::Stored,
        filters: match format {
            WriteFormat::Rar5 => WriteOptions::default().filters,
            WriteFormat::Rar4(_) => rarkit::FilterPolicy::Off,
        },
        ..WriteOptions::default()
    })
    .expect("options");
    let one = vec![1u8; 3000];
    let two = vec![2u8; 5000];
    for (name, data) in [(&b"one.txt"[..], &one), (&b"two.txt"[..], &two)] {
        writer
            .add(MemberSpec {
                name,
                payload: Payload::Bytes(data),
                mtime: None,
                attributes: 0o644,
                host_os: rarkit::HostOs::Unix,
                is_directory: false,
            })
            .expect("add");
    }
    let mut out = Vec::new();
    writer.finish_into(&mut out).expect("finish");
    out
}

/// A source that answers as `bytes` until `broken` is set, then fails
/// every read that reaches `bad`; and, when `interrupt` is set, answers
/// `Interrupted` on every other call.
struct Flaky {
    bytes: Vec<u8>,
    broken: AtomicBool,
    bad: u64,
    interrupt: bool,
    calls: AtomicU64,
}

impl Flaky {
    fn new(bytes: Vec<u8>, bad: u64, interrupt: bool) -> Flaky {
        Flaky {
            bytes,
            broken: AtomicBool::new(false),
            bad,
            interrupt,
            calls: AtomicU64::new(0),
        }
    }
}

impl RangeSource for Flaky {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.broken.load(Ordering::Relaxed) && offset + buf.len() as u64 > self.bad {
            return Err(std::io::Error::other("disk read error"));
        }
        if self.interrupt && self.calls.fetch_add(1, Ordering::Relaxed).is_multiple_of(2) {
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        RangeSource::read_at(&self.bytes, offset, buf)
    }
    fn available(&self) -> u64 {
        self.bytes.len() as u64
    }
    fn len(&self) -> Option<u64> {
        Some(self.bytes.len() as u64)
    }
}

fn formats() -> [WriteFormat; 2] {
    [
        WriteFormat::Rar5,
        WriteFormat::Rar4(rarkit::Rar4Version::V29),
    ]
}

#[test]
fn a_failing_source_read_is_a_source_error() {
    for format in formats() {
        let bytes = archive(format);
        let len = bytes.len() as u64;
        // Fails inside the second member's data, past every header the
        // rewrite plans from.
        let src = Arc::new(Flaky::new(bytes, len - 2000, false));
        let archive = Archive::open(src.clone() as Arc<dyn RangeSource>, &ReadOptions::default())
            .expect("open");
        src.broken.store(true, Ordering::Relaxed);
        let mut out = Vec::new();
        let err = edit::lock(&archive, &mut out).expect_err("a broken source");
        assert!(
            matches!(err.kind(), ErrorKind::Source(_)),
            "{format:?}: {:?}",
            err.kind()
        );
    }
}

#[test]
fn an_interrupted_source_read_is_retried() {
    for format in formats() {
        let bytes = archive(format);
        let clean = {
            let a = Archive::open(
                Arc::new(bytes.clone()) as Arc<dyn RangeSource>,
                &ReadOptions::default(),
            )
            .expect("open");
            let mut out = Vec::new();
            edit::lock(&a, &mut out).expect("lock");
            out
        };
        // Interrupted on every other call, the plan's and the copy's.
        let src = Arc::new(Flaky::new(bytes, u64::MAX, true));
        let archive =
            Archive::open(src as Arc<dyn RangeSource>, &ReadOptions::default()).expect("open");
        let mut out = Vec::new();
        edit::lock(&archive, &mut out).unwrap_or_else(|e| panic!("{format:?}: {e}"));
        assert_eq!(out, clean, "{format:?}");
    }
}

/// A header the plan reads that fails is the edit's failure before any
/// output: nothing written, and the source's error.
#[test]
fn a_source_failing_while_the_rewrite_plans_writes_nothing() {
    let bytes = archive(WriteFormat::Rar5);
    // Every read fails once broken: the plan's first read of a member
    // header is the first to meet it.
    let src = Arc::new(Flaky::new(bytes, 0, false));
    let archive =
        Archive::open(src.clone() as Arc<dyn RangeSource>, &ReadOptions::default()).expect("open");
    src.broken.store(true, Ordering::Relaxed);
    let mut out = Vec::new();
    let err = edit::lock(&archive, &mut out).expect_err("a broken source");
    assert!(
        matches!(err.kind(), ErrorKind::Source(_)),
        "{:?}",
        err.kind()
    );
    assert!(
        out.is_empty(),
        "{} bytes written before the failure",
        out.len()
    );
}
