//! One archive, one verdict, at `-mt1` and at the default width: a RAR 5
//! block wholly PAST its member's declared end (SPEC-H2 3.1).
//!
//! - Tables that do not read there (an empty main table a symbol is read
//!   from, or main lengths that over-subscribe the code): the member
//!   passes, the decode ends, and the set in force is DROPPED, so the next
//!   member, leaning on the carried set, fails `EmptyTable`.
//! - A symbol that fails there (a match under a distance table with no
//!   code, which is `EmptyTable` at a symbol read): the block ends, the
//!   member passes, its next block is decoded and the set is KEPT, so the
//!   next member decodes under it.
//! - An empty main table no symbol is read from is legal (3.4), and the
//!   member's next block is decoded.
//!
//! The chain: M0 declares 3 bytes (`aaa`) or none and owns the block under
//! test and a last block; M1 leans on the set in force and spells `xy`.
//! Before 11 Nov 2026 the sequential reader at its default width, whose
//! chain decode-ahead decodes M1 on a lane under the set it carried, and
//! the same reader at `-mt1` gave opposite verdicts on M1, and a member
//! declaring zero bytes went on past an empty main table to its next block.
//!
//! The paths: the sequential reader with the decode-ahead allowed and
//! refused, at the default width and at 1 and 4 workers, and
//! `extract_parallel` at 1 and 2. M0 also comes 16 MiB long, the size
//! at which the reader's default width shares a member out across tape
//! lanes while `-mt1` decodes it on the caller's thread. Memory: one 128
//! KiB dictionary, archives of under 16 KiB, and at most two copies of
//! the 16 MiB member held by the test's sink.

use std::sync::{Arc, Mutex};

use rarkit::{
    extract_parallel, Disposition, MemberInfo, MemberOutcome, ParallelSink, RangeSource,
    ReadOptions, Result, Sink,
};

/// Most significant bit first, like a block's payload (SPEC-H2 3.2).
#[derive(Default)]
struct Bits {
    bytes: Vec<u8>,
    count: usize,
}

impl Bits {
    fn put(&mut self, value: u32, width: u32) {
        for step in (0..width).rev() {
            if self.count.is_multiple_of(8) {
                self.bytes.push(0);
            }
            if (value >> step) & 1 != 0 {
                self.bytes[self.count / 8] |= 1 << (7 - self.count % 8);
            }
            self.count += 1;
        }
    }
}

const MAIN: usize = 306;
const DISTANCE: usize = 64;
const ALIGN: usize = 16;
const LENGTH: usize = 44;

/// The code lengths a block sends: every main symbol at 9 bits (so a
/// symbol's code is its number), distances at 6, alignment at 4, lengths
/// at 6, each list replaceable.
#[derive(Clone)]
struct Lengths {
    main: Vec<u32>,
    distance: Vec<u32>,
}

impl Default for Lengths {
    fn default() -> Lengths {
        Lengths {
            main: vec![9; MAIN],
            distance: vec![6; DISTANCE],
        }
    }
}

/// One block: its tables when `tables` is given, the body `fill` writes,
/// and the last flag.
fn block(tables: Option<&Lengths>, last: bool, fill: impl FnOnce(&mut Bits)) -> Vec<u8> {
    let mut payload = Bits::default();
    if let Some(lengths) = tables {
        // The code length alphabet: 20 symbols, all 5 bits.
        for _ in 0..20 {
            payload.put(5, 4);
        }
        let mut all = lengths.main.clone();
        all.extend(&lengths.distance);
        all.extend(std::iter::repeat_n(4, ALIGN));
        all.extend(std::iter::repeat_n(6, LENGTH));
        for length in all {
            payload.put(length, 5);
        }
    }
    fill(&mut payload);
    if payload.bytes.is_empty() {
        payload.put(0, 1);
    }
    let final_bits = payload.count - (payload.bytes.len() - 1) * 8;
    let size = u16::try_from(payload.bytes.len()).expect("two size bytes hold it");
    let [low, high] = size.to_le_bytes();
    let mut flags = (((final_bits - 1) as u8) & 7) | 1 << 3;
    if tables.is_some() {
        flags |= 0x80;
    }
    if last {
        flags |= 0x40;
    }
    let mut out = vec![flags, 0x5a ^ flags ^ low ^ high, low, high];
    out.extend_from_slice(&payload.bytes);
    out
}

fn literals(bits: &mut Bits, text: &[u8]) {
    for &byte in text {
        bits.put(u32::from(byte), 9);
    }
}

/// A match of length slot 0 whose distance is then read: under a
/// distance table with no code that read is `EmptyTable`.
fn match_head(bits: &mut Bits) {
    bits.put(262, 9);
    bits.put(0, 6);
}

/// A delta record of 8 bytes at offset 0, one channel: it writes nothing.
fn delta_record(bits: &mut Bits) {
    bits.put(256, 9);
    for value in [0, 8] {
        bits.put(0, 2);
        bits.put(value, 8);
    }
    bits.put(0, 3);
    bits.put(0, 5);
}

/// The block under test, which lies wholly past M0's declared end.
#[derive(Clone, Copy, Debug)]
enum Past {
    FilterThenEmptyDistance,
    EmptyDistanceFirst,
    EmptyMainAsked,
    EmptyMainUnasked,
    OverSubscribed,
}

impl Past {
    fn drops(self) -> bool {
        matches!(self, Past::EmptyMainAsked | Past::OverSubscribed)
    }

    fn keeps(self) -> bool {
        matches!(
            self,
            Past::FilterThenEmptyDistance | Past::EmptyDistanceFirst
        )
    }

    fn block(self) -> Vec<u8> {
        let mut lengths = Lengths::default();
        match self {
            Past::FilterThenEmptyDistance | Past::EmptyDistanceFirst => {
                lengths.distance = vec![0; DISTANCE];
            }
            Past::EmptyMainAsked | Past::EmptyMainUnasked => lengths.main = vec![0; MAIN],
            Past::OverSubscribed => lengths.main = vec![1; MAIN],
        }
        block(Some(&lengths), false, |bits| match self {
            Past::FilterThenEmptyDistance => {
                delta_record(bits);
                match_head(bits);
            }
            Past::EmptyDistanceFirst => match_head(bits),
            Past::EmptyMainAsked => bits.put(0, 9),
            Past::EmptyMainUnasked | Past::OverSubscribed => {}
        })
    }

    /// M0's last block: `b` leaning on a kept set, or under its own set
    /// where the block under test drops it, so a decode that wrongly went
    /// on would put a set back in force.
    fn last(self) -> Vec<u8> {
        let own = (!self.keeps()).then(Lengths::default);
        block(own.as_ref(), true, |bits| literals(bits, b"b"))
    }
}

fn vint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn header(body: &[u8]) -> Vec<u8> {
    let mut sized = Vec::new();
    vint(&mut sized, body.len() as u64);
    sized.extend_from_slice(body);
    let mut out = rarkit::checksum::crc32(&sized).to_le_bytes().to_vec();
    out.extend_from_slice(&sized);
    out
}

/// A solid archive of `members`, each its packed bytes and declared size,
/// with no checksum field.
fn archive(members: &[(Vec<u8>, u64)]) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    let mut main = Vec::new();
    vint(&mut main, 1);
    vint(&mut main, 0);
    vint(&mut main, 0x04);
    out.extend(header(&main));
    for (index, (packed, unpacked)) in members.iter().enumerate() {
        let mut body = Vec::new();
        vint(&mut body, 2); // a file header
        vint(&mut body, 2); // a data area follows
        vint(&mut body, packed.len() as u64);
        vint(&mut body, 0); // no CRC32 field
        vint(&mut body, *unpacked);
        vint(&mut body, 0); // attributes
                            // Algorithm 0, the solid bit on every member but the first,
                            // method 3, a 128 KiB dictionary.
        vint(&mut body, (u64::from(index > 0) << 6) | (3 << 7));
        vint(&mut body, 0); // host
        let name = format!("m{index}");
        vint(&mut body, name.len() as u64);
        body.extend_from_slice(name.as_bytes());
        out.extend(header(&body));
        out.extend_from_slice(packed);
    }
    let mut end = Vec::new();
    vint(&mut end, 5);
    vint(&mut end, 0);
    vint(&mut end, 0);
    out.extend(header(&end));
    out
}

/// How many 4,097 byte matches the large M0 makes after its one literal:
/// 16 MiB and a byte in all, at the floor where the reader's default
/// width shares a member out across tape lanes.
const LONG_MATCHES: u64 = 4096;
/// The large M0's declared size.
const LONG: u64 = 1 + LONG_MATCHES * 4097;

/// A fresh match of 4,097 bytes at distance 1: length slot 43, whose
/// base is 3,586 with 9 extra bits (SPEC-H2 3.5), and distance slot 0.
fn long_match(bits: &mut Bits) {
    bits.put(262 + 43, 9);
    bits.put(511, 9);
    bits.put(0, 6);
}

fn chain(past: Past, declared: u64) -> Vec<u8> {
    let mut first = Vec::new();
    if declared == LONG {
        first.extend(block(Some(&Lengths::default()), false, |bits| {
            literals(bits, b"a");
            for _ in 0..LONG_MATCHES {
                long_match(bits);
            }
        }));
    } else if declared > 0 {
        first.extend(block(Some(&Lengths::default()), false, |bits| {
            literals(bits, b"aaa")
        }));
    }
    first.extend(past.block());
    first.extend(past.last());
    let leaning = block(None, true, |bits| literals(bits, b"xy"));
    archive(&[(first, declared), (leaning, 2)])
}

/// What each member closed with: its bytes and whether it passed.
type Closed = Vec<(Vec<u8>, bool)>;

#[derive(Default)]
struct Keep {
    members: Mutex<Closed>,
}

impl Keep {
    fn closed(&self, out: Option<Vec<u8>>, outcome: &MemberOutcome) {
        self.members
            .lock()
            .expect("lock")
            .push((out.unwrap_or_default(), outcome.checksum_ok != Some(false)));
    }
}

impl Sink for Keep {
    type Out = Vec<u8>;

    fn open(&mut self, _member: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        Ok(Disposition::Write(Vec::new()))
    }

    fn close(
        &mut self,
        _member: &MemberInfo<'_>,
        out: Option<Vec<u8>>,
        outcome: &MemberOutcome,
    ) -> Result<()> {
        self.closed(out, outcome);
        Ok(())
    }
}

impl ParallelSink for Keep {
    type Out = Vec<u8>;

    fn open(&self, _member: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        Ok(Disposition::Write(Vec::new()))
    }

    fn close(
        &self,
        _member: &MemberInfo<'_>,
        out: Option<Vec<u8>>,
        outcome: &MemberOutcome,
    ) -> Result<()> {
        self.closed(out, outcome);
        Ok(())
    }
}

/// Every member's close, and the error kind the read ended with.
type Read = (Closed, Option<String>);

/// Every read path over one archive, labelled.
fn every_path(bytes: &[u8]) -> Vec<(String, Read)> {
    let source = || -> Vec<Arc<dyn RangeSource>> { vec![Arc::new(bytes.to_vec())] };
    let kind = |end: Result<rarkit::ExtractReport>| end.err().map(|e| format!("{:?}", e.kind()));
    let mut reads = Vec::new();
    for ahead in [true, false] {
        for workers in [None, Some(1), Some(4)] {
            let options = ReadOptions::default().with_workers(workers);
            let mut sink = Keep::default();
            rarkit::probe::set_ahead_off(!ahead);
            let end = rarkit::extract(source(), &options, &mut sink, &mut ());
            rarkit::probe::set_ahead_off(false);
            reads.push((
                format!("sequential, ahead {ahead}, workers {workers:?}"),
                (sink.members.into_inner().expect("lock"), kind(end)),
            ));
        }
    }
    for width in [1, 2] {
        let sink = Keep::default();
        let end = extract_parallel(source(), &ReadOptions::default(), &sink, width);
        reads.push((
            format!("parallel, {width} wide"),
            (sink.members.into_inner().expect("lock"), kind(end)),
        ));
    }
    reads
}

#[test]
fn a_block_past_the_declared_end_has_one_verdict_at_every_width() {
    let mut wrong = Vec::new();
    for past in [
        Past::FilterThenEmptyDistance,
        Past::EmptyDistanceFirst,
        Past::EmptyMainAsked,
        Past::EmptyMainUnasked,
        Past::OverSubscribed,
    ] {
        for declared in [3u64, 0, LONG] {
            let first = if declared == LONG {
                (vec![b'a'; LONG as usize], true)
            } else {
                (b"aaa"[..declared as usize].to_vec(), true)
            };
            for (path, (closed, end)) in every_path(&chain(past, declared)) {
                let ok = if past.drops() {
                    end.as_deref() == Some("Corrupt(Rar5(EmptyTable))")
                        && closed.first() == Some(&first)
                } else {
                    end.is_none() && closed == vec![first.clone(), (b"xy".to_vec(), true)]
                };
                if !ok {
                    let shown: Vec<(usize, &[u8], bool)> = closed
                        .iter()
                        .map(|(bytes, ok)| (bytes.len(), &bytes[..bytes.len().min(4)], *ok))
                        .collect();
                    wrong.push(format!(
                        "{past:?}, M0 declares {declared}, {path}: {shown:?}, {end:?}"
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A source that fails every read touching `[from, to)`.
struct FailingRange {
    bytes: Vec<u8>,
    from: u64,
    to: u64,
}

impl RangeSource for FailingRange {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let end = offset.saturating_add(buf.len() as u64);
        if offset < self.to && end > self.from {
            return Err(std::io::Error::other("planted"));
        }
        let at = usize::try_from(offset).unwrap_or(usize::MAX);
        let Some(rest) = self.bytes.get(at..) else {
            return Ok(0);
        };
        let n = rest.len().min(buf.len());
        buf[..n].copy_from_slice(&rest[..n]);
        Ok(n)
    }

    fn available(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn len(&self) -> Option<u64> {
        Some(self.bytes.len() as u64)
    }
}

/// A member declaring ZERO bytes still reads its blocks (SPEC-H2 3.1),
/// and when that READ fails, the read fails with `Source` (SPEC-API 2.8)
/// at every width; the member's owing no bytes does not hide it.
///
/// A GUARD, not a red test: on the build before 11 Nov 2026 the decoder
/// dropped every error of the zero byte member's walk, and this archive
/// still failed `Source` because the reader reports its source's failure
/// on its own. The decoder's half is held by
/// `rar5_lz::tests::tables_past_end_arms`.
#[test]
fn a_zero_byte_member_whose_source_fails_fails_the_read_at_every_width() {
    let tables = block(Some(&Lengths::default()), true, |bits| {
        literals(bits, b"ab")
    });
    let leaning = block(None, true, |bits| literals(bits, b"xy"));
    let bytes = archive(&[(tables.clone(), 0), (leaning, 2)]);
    // The zero byte member's data: the first place its block's bytes
    // stand in the archive.
    let from = bytes
        .windows(tables.len())
        .position(|w| w == tables.as_slice())
        .expect("the member's data") as u64;
    let source = || -> Vec<Arc<dyn RangeSource>> {
        vec![Arc::new(FailingRange {
            bytes: bytes.clone(),
            from: from + 1,
            to: from + tables.len() as u64,
        })]
    };
    let kind = |end: Result<rarkit::ExtractReport>| end.err().map(|e| format!("{:?}", e.kind()));
    let mut wrong = Vec::new();
    for ahead in [true, false] {
        for workers in [None, Some(1), Some(4)] {
            let options = ReadOptions::default().with_workers(workers);
            let mut sink = Keep::default();
            rarkit::probe::set_ahead_off(!ahead);
            let end = kind(rarkit::extract(source(), &options, &mut sink, &mut ()));
            rarkit::probe::set_ahead_off(false);
            if !end.as_deref().is_some_and(|e| e.starts_with("Source")) {
                wrong.push(format!("ahead {ahead}, workers {workers:?}: {end:?}"));
            }
        }
    }
    for width in [1, 2] {
        let sink = Keep::default();
        let end = kind(extract_parallel(
            source(),
            &ReadOptions::default(),
            &sink,
            width,
        ));
        if !end.as_deref().is_some_and(|e| e.starts_with("Source")) {
            wrong.push(format!("parallel, {width} wide: {end:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
