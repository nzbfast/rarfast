//! The recovery paths and the checksum helpers against what a caller's
//! source or reader may do (API 2.1 and 3.1).
//!
//! - A source or reader that claims more bytes than it was given room
//!   for is held to the room; the count was used to slice the buffer and
//!   panicked.
//! - `crc32_reader` asks an `Interrupted` read again, as `Read` asks of
//!   its callers; it used to return the interruption as the answer.
//! - A repair copies the volume to its final length or fails
//!   `Truncated`: a source that ended before the length it declared
//!   stopped the copy quietly, and the short file was reported mended.
//!   For the RAR 5 inline record and for the RAR 4 one.
//!
//! Width and memory: archives of 64 KiB, one worker, the default policy.

use std::io::Read;

use rarkit::checksum::{crc32, crc32_reader};
use rarkit::rev5::{self, RevOptions};
use rarkit::{
    ErrorKind, FilterPolicy, HostOs, MemberSpec, MemoryPolicy, Payload, RangeSource, Rar4Version,
    ReadOptions, WriteFormat, WriteMethod, WriteOptions, Writer,
};

/// Bytes served as stated, with a count `extra` past what was asked and
/// a length `longer` past what it holds.
struct Liar {
    bytes: Vec<u8>,
    extra: usize,
    longer: u64,
}

impl RangeSource for Liar {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.bytes.as_slice().read_at(offset, buf)?;
        Ok(if n == 0 { 0 } else { n + self.extra })
    }
    fn available(&self) -> u64 {
        self.bytes.len() as u64
    }
    fn len(&self) -> Option<u64> {
        Some(self.bytes.len() as u64 + self.longer)
    }
}

#[test]
fn a_source_claiming_more_than_its_room_does_not_panic_a_payload_check() {
    let data: Vec<std::sync::Arc<dyn RangeSource>> = (0..2u64)
        .map(|i| {
            std::sync::Arc::new(rarkit_testdata::scramble(0x63_0000 + i, 4 << 10))
                as std::sync::Arc<dyn RangeSource>
        })
        .collect();
    let mut rev: Vec<Vec<u8>> = Vec::new();
    rev5::create(
        &data,
        1,
        &RevOptions {
            memory: MemoryPolicy::default(),
        },
        &mut rev,
    )
    .unwrap();
    let info = rev5::inspect(&rev[0].as_slice()).unwrap();
    let liar = Liar {
        bytes: rev[0].clone(),
        extra: 5,
        longer: 0,
    };
    let answer = std::panic::catch_unwind(|| info.verify_payload(&liar))
        .expect("verify_payload panicked on an over-claiming source");
    assert!(answer.unwrap());
}

/// A reader that is interrupted before every read, and may claim more
/// than it was given room for.
struct Fussy {
    bytes: std::io::Cursor<Vec<u8>>,
    interrupt: bool,
    extra: usize,
}

impl Read for Fussy {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.interrupt = !self.interrupt;
        if self.interrupt {
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        let n = self.bytes.read(buf)?;
        Ok(if n == 0 {
            0
        } else {
            (n + self.extra).min(buf.len() + self.extra)
        })
    }
}

#[test]
fn crc32_reader_asks_an_interrupted_read_again() {
    let bytes = rarkit_testdata::scramble(0x63_1000, 3 << 20);
    let mut reader = Fussy {
        bytes: std::io::Cursor::new(bytes.clone()),
        interrupt: false,
        extra: 0,
    };
    assert_eq!(
        crc32_reader(&mut reader).unwrap(),
        (bytes.len() as u64, crc32(&bytes))
    );
}

#[test]
fn crc32_reader_holds_a_reader_to_its_room() {
    let bytes = rarkit_testdata::scramble(0x63_2000, 100);
    let mut reader = Fussy {
        bytes: std::io::Cursor::new(bytes),
        interrupt: true,
        extra: 1 << 30,
    };
    let answer = std::panic::catch_unwind(move || crc32_reader(&mut reader).map(|(n, _)| n));
    assert!(
        answer.is_ok(),
        "crc32_reader panicked on an over-claiming reader"
    );
}

fn member(name: &[u8], data: &[u8]) -> MemberSpec<'static> {
    MemberSpec {
        name: Box::leak(name.to_vec().into_boxed_slice()),
        payload: Payload::Bytes(Box::leak(data.to_vec().into_boxed_slice())),
        mtime: None,
        attributes: 0o100644,
        host_os: HostOs::Unix,
        is_directory: false,
    }
}

fn archive(format: WriteFormat) -> Vec<u8> {
    let mut writer = Writer::new(WriteOptions {
        format,
        method: WriteMethod::Stored,
        filters: FilterPolicy::Off,
        host_os: HostOs::Unix,
        recovery_percent: Some(10),
        workers: Some(1),
        ..WriteOptions::default()
    })
    .expect("options");
    let data = rarkit_testdata::scramble(0x63_3000, 64 << 10);
    writer.add(member(b"data.bin", &data)).expect("add");
    let mut out = Vec::new();
    writer.finish_into(&mut out).expect("finish");
    out
}

/// Damage one byte of the member, then repair from a source that
/// declares 100 bytes more than it holds.
fn repair_declared_longer(format: WriteFormat) {
    let whole = archive(format);
    let mut damaged = whole.clone();
    damaged[4_000] ^= 0x5a;

    // The control: the true length mends it whole.
    let mut mended = Vec::new();
    rarkit::recovery::repair_inline(&damaged, &ReadOptions::default(), &mut mended).unwrap();
    assert_eq!(mended, whole, "the control did not mend");

    let liar = Liar {
        bytes: damaged,
        extra: 0,
        longer: 100,
    };
    let mut mended = Vec::new();
    match rarkit::recovery::repair_inline(&liar, &ReadOptions::default(), &mut mended) {
        Err(e) => assert!(matches!(e.kind(), ErrorKind::Truncated), "{:?}", e.kind()),
        Ok(report) => panic!(
            "reported {report:?} and wrote {} of a declared {} bytes",
            mended.len(),
            whole.len() + 100
        ),
    }
}

#[test]
fn a_rar5_repair_from_a_source_short_of_its_length_is_truncated() {
    repair_declared_longer(WriteFormat::Rar5);
}

#[test]
fn a_rar4_repair_from_a_source_short_of_its_length_is_truncated() {
    repair_declared_longer(WriteFormat::Rar4(Rar4Version::V40));
}
