//! A caller's refused `open` outranks the walk's later failure on the same
//! member, with decode-ahead as without it (SPEC-API 4.4: `open` is
//! "called once per member, in archive order, before any byte of it", and
//! "errors from `open` ... abort the operation and come back as
//! `ErrorKind::Caller`"; 8.3: "the operation reports the FIRST failure in
//! archive order").
//!
//! FOUND by `crates/rarkit/fuzz:f_extract_any` in the pre-publish campaign
//! of 10 Nov 2026 (aarch64), input
//! `crash-66d8d461c87f195413f90e18cf22a48511bb2092`, 306 bytes, kept below
//! as [`FUZZ_INPUT`] and deliberately not a committed seed: `f04_solid.rar`
//! with its body exclusive-ored in from byte 13, read through damage, and a
//! sink that refuses the SECOND member's `open`. The sequential path ends
//! `Caller`, at that `open`, having read none of the member. With
//! decode-ahead the walk had already gone on to decode that member while
//! the member before it was still ahead of the caller, met the end of the
//! source inside it (`Truncated`), and asked the caller's `open` only when
//! it settled - and threw the refusal away, so `Truncated` came back.
//!
//! Not a member that fails part way: no byte of the refused member reaches
//! the sink on either path, and the opens and closes agree. What differs is
//! only which of two errors is reported, and the refusal is first.
//!
//! In a test binary of its own because the decode-ahead and offload
//! settings it sets are per thread.

#![cfg(all(feature = "parallel", feature = "test-support"))]

use std::sync::Arc;

use rarkit::{
    extract, Disposition, ErrorKind, MemberInfo, MemberOutcome, MemoryPolicy, RangeSource,
    ReadOptions, Result, Sink,
};

const F04: &[u8] = include_bytes!("../../../specs/vectors-F/archives/f04_solid.rar");

/// The fuzz input as found: chunk 255, vector 3 (`f04_solid.rar`), budget
/// byte 0xff (32 MiB, read through damage, decode-ahead), the refusal mask
/// 2 (the second `open`), then the damage, exclusive-ored in at `16 * 13`
/// modulo the archive's length.
const FUZZ_INPUT: [u8; 306] = [
    0xff, 0x10, 0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x25, 0x00,
    0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x24, 0x09, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x25, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00,
    0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0xeb, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x07, 0xab, 0x55, 0x55, 0x55, 0x55, 0x55, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x38, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x45, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x07, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x13,
];

/// A source answering at most `chunk` bytes a read, as the target's does.
struct Choppy {
    data: Vec<u8>,
    chunk: usize,
}

impl RangeSource for Choppy {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        let Some(rest) = self.data.get(start..) else {
            return Ok(0);
        };
        let n = rest.len().min(buf.len()).min(self.chunk);
        buf[..n].copy_from_slice(&rest[..n]);
        Ok(n)
    }
    fn available(&self) -> u64 {
        self.data.len() as u64
    }
    fn len(&self) -> Option<u64> {
        Some(self.data.len() as u64)
    }
}

/// Refuses the `open`s whose bit is set in `refuse`, and counts.
struct Fickle {
    refuse: u64,
    opened: u32,
    closed: u32,
}

impl Sink for Fickle {
    type Out = Vec<u8>;
    fn open(&mut self, _m: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        let bit = self.opened.min(63);
        self.opened += 1;
        if self.refuse >> bit & 1 != 0 {
            return Err(rarkit::Error::caller(std::io::Error::other("refused")));
        }
        Ok(Disposition::Write(Vec::new()))
    }
    fn close(
        &mut self,
        _m: &MemberInfo<'_>,
        _o: Option<Vec<u8>>,
        _r: &MemberOutcome,
    ) -> Result<()> {
        self.closed += 1;
        Ok(())
    }
}

#[test]
fn a_refused_open_outranks_the_walk_s_later_failure() {
    let data = &FUZZ_INPUT[..];
    let (chunk, seed, budget) = (data[0], data[1], data[2]);
    let refuse = u64::from_le_bytes(data[3..11].try_into().expect("eight bytes"));
    let mut bytes = F04.to_vec();
    let at = usize::from(seed) * 13 % bytes.len();
    for (i, b) in data[11..].iter().enumerate().take(bytes.len() - at) {
        bytes[at + i] ^= b;
    }
    let src: Arc<dyn RangeSource> = Arc::new(Choppy {
        data: bytes,
        chunk: usize::from(chunk).max(1),
    });
    rarkit::probe::set_offload_floor(Some(0));
    let opts = ReadOptions::default()
        .with_memory(MemoryPolicy::from_limit(
            1u64 << (20 + u32::from(budget % 10)),
        ))
        .with_password(Some(rarkit::Password::from("Secret")))
        .with_read_damaged(true)
        .with_versions(true)
        .with_workers(Some(4));
    let mut answers = Vec::new();
    for ahead in [false, true] {
        rarkit::probe::set_seq_ahead(Some(ahead));
        let mut sink = Fickle {
            refuse,
            opened: 0,
            closed: 0,
        };
        let outcome = extract(vec![Arc::clone(&src)], &opts, &mut sink, &mut ());
        assert!(
            matches!(outcome.as_ref().map_err(|e| e.kind()), Err(ErrorKind::Caller)),
            "decode-ahead {ahead}: the refusal at the second open is the first failure, got {outcome:?}"
        );
        answers.push((sink.opened, sink.closed));
    }
    rarkit::probe::set_seq_ahead(None);
    rarkit::probe::set_offload_floor(None);
    assert_eq!(
        answers[0], answers[1],
        "opens and closes, sequential then ahead"
    );
    assert_eq!(answers[0].0, 2, "the refused open is the second");
}
