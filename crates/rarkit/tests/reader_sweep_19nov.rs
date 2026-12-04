//! The reader's items of the 19 Nov 2026 bug sweep, each pinned against
//! the specification that settles it:
//!
//! - READ-1: the window a RAR 3, 2.0, 1.5 or 1.3 member NEEDS is held to
//!   `MemoryPolicy::max_window` before any allocation (spec F 4.2), as a
//!   RAR 5 member's is, on every volume of a set.
//! - READ-2: a stored split member whose later header declares a packed
//!   size near `u64::MAX` neither overflows nor writes past its declared
//!   size (SPEC-API 2.1, spec F 4.2).
//! - READ-7: `SplitCheck::Strict` refuses a MIDDLE fragment header with no
//!   CRC32 field, as it refuses the first's (spec F 3.5.4, 3.5.6).
//! - READ-8: an enciphered COMPRESSED comment is decoded whole and judged
//!   by its MAC-converted checksum (spec F 3.2.9 S3, spec K 3.7.6).
//! - READ-9: a RAR 4 link with an EMPTY target is `Corrupt(Redirection)`
//!   (spec F 2.3, 3.8.1).
//! - 18 Nov #7: a RAR 4 continuation volume whose first member starts on a
//!   member boundary is not the first; its end block's number says so
//!   (spec F 3.5.3, case 2).
//! - 18 Nov #10: `Archive::open` polls the cancel flag (SPEC-API 4.3).
//! - 18 Nov #11: a source error while the comment is fetched is the
//!   open's error, not a missing comment (SPEC-API 2.1).
//!
//! Every archive here is built in memory from the container layouts of
//! spec F, or is a checked-in fixture; nothing needs more than ~70 MiB.

use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rarkit::{
    extract, extract_parallel, Archive, Corruption, Disposition, ErrorKind, HostOs, MemberInfo,
    MemberOutcome, MemberSpec, MemoryPolicy, ParallelSink, Password, Payload, RangeSource,
    Rar4Version, ReadOptions, Resource, Result, Sink, SplitCheck, WriteFormat, WriteMethod,
    WriteOptions, Writer,
};

fn arcs(volumes: Vec<Vec<u8>>) -> Vec<Arc<dyn RangeSource>> {
    volumes
        .into_iter()
        .map(|v| Arc::new(v) as Arc<dyn RangeSource>)
        .collect()
}

fn fixture(path: &str) -> Vec<u8> {
    let full = format!("{}/../../{path}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&full).unwrap_or_else(|e| panic!("{full}: {e}"))
}

// ---------------------------------------------------------------------
// The older container (spec F 3.3): blocks of seven common bytes, the
// header checksum the low half of a CRC32 over the bytes after it.

const MARK4: &[u8] = b"Rar!\x1a\x07\x00";

fn block4(kind: u8, flags: u16, fields: &[u8]) -> Vec<u8> {
    let size = u16::try_from(7 + fields.len()).expect("a short header");
    let mut b = vec![0, 0, kind];
    b.extend_from_slice(&flags.to_le_bytes());
    b.extend_from_slice(&size.to_le_bytes());
    b.extend_from_slice(fields);
    let crc = crc32fast::hash(&b[2..]) as u16;
    b[..2].copy_from_slice(&crc.to_le_bytes());
    b
}

/// The main header: two reserved fields after the common bytes.
fn main4(flags: u16) -> Vec<u8> {
    block4(0x73, flags, &[0; 6])
}

/// The end block, with its volume number when `number` is given (3.3.10).
fn end4(next: bool, number: Option<u16>) -> Vec<u8> {
    let mut flags = 0x4000u16;
    let mut fields = Vec::new();
    if next {
        flags |= 0x0001;
    }
    if let Some(n) = number {
        flags |= 0x0008;
        fields.extend_from_slice(&n.to_le_bytes());
    }
    block4(0x7B, flags, &fields)
}

struct File4<'a> {
    flags: u16,
    packed: u64,
    unpacked: u64,
    host: u8,
    crc: u32,
    version: u8,
    method: u8,
    attributes: u32,
    name: &'a [u8],
}

/// A file header (3.3.4); 0x8000 (a data area follows) is always set, and
/// 0x0100 (high size halves) whenever a size needs it.
fn file4(f: &File4<'_>) -> Vec<u8> {
    let high = f.packed > u64::from(u32::MAX) || f.unpacked > u64::from(u32::MAX);
    let flags = f.flags | 0x8000 | if high { 0x0100 } else { 0 };
    let mut fields = Vec::new();
    fields.extend_from_slice(&(f.packed as u32).to_le_bytes());
    fields.extend_from_slice(&(f.unpacked as u32).to_le_bytes());
    fields.push(f.host);
    fields.extend_from_slice(&f.crc.to_le_bytes());
    fields.extend_from_slice(&0x5A21_0000u32.to_le_bytes());
    fields.push(f.version);
    fields.push(f.method);
    fields.extend_from_slice(&(f.name.len() as u16).to_le_bytes());
    fields.extend_from_slice(&f.attributes.to_le_bytes());
    if high {
        fields.extend_from_slice(&((f.packed >> 32) as u32).to_le_bytes());
        fields.extend_from_slice(&((f.unpacked >> 32) as u32).to_le_bytes());
    }
    fields.extend_from_slice(f.name);
    block4(0x74, flags, &fields)
}

fn stored4<'a>(name: &'a [u8], data: &[u8]) -> File4<'a> {
    File4 {
        flags: 0,
        packed: data.len() as u64,
        unpacked: data.len() as u64,
        host: 2,
        crc: crc32fast::hash(data),
        version: 20,
        method: 0x30,
        attributes: 0x20,
        name,
    }
}

/// Each FILE block (header and data area) of an archive this crate wrote,
/// in order, as raw bytes.
fn file_blocks4(archive: &[u8]) -> Vec<Vec<u8>> {
    let mut at = MARK4.len();
    let mut out = Vec::new();
    while at + 7 <= archive.len() {
        let kind = archive[at + 2];
        let flags = u16::from_le_bytes([archive[at + 3], archive[at + 4]]);
        let size = usize::from(u16::from_le_bytes([archive[at + 5], archive[at + 6]]));
        let mut data = 0u64;
        if flags & 0x8000 != 0 {
            data = u64::from(u32::from_le_bytes(
                archive[at + 7..at + 11].try_into().unwrap(),
            ));
            if kind == 0x74 && flags & 0x0100 != 0 {
                data |= u64::from(u32::from_le_bytes(
                    archive[at + 32..at + 36].try_into().unwrap(),
                )) << 32;
            }
        }
        let end = at + size + data as usize;
        if kind == 0x74 {
            out.push(archive[at..end].to_vec());
        }
        at = end;
    }
    out
}

// ---------------------------------------------------------------------
// RAR 5 (spec F 3.2): a CRC32, a vint size, then the header's fields.

const MARK5: &[u8] = b"Rar!\x1a\x07\x01\x00";

fn vint(mut n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let low = (n & 0x7F) as u8;
        n >>= 7;
        if n == 0 {
            out.push(low);
            return out;
        }
        out.push(low | 0x80);
    }
}

fn block5(kind: u64, flags: u64, body: &[u8], data: Option<u64>) -> Vec<u8> {
    let mut fields = vint(kind);
    fields.extend(vint(flags | if data.is_some() { 0x0002 } else { 0 }));
    if let Some(len) = data {
        fields.extend(vint(len));
    }
    fields.extend_from_slice(body);
    let mut sized = vint(fields.len() as u64);
    sized.extend(fields);
    let mut b = crc32fast::hash(&sized).to_le_bytes().to_vec();
    b.extend(sized);
    b
}

fn main5(volume: Option<u64>) -> Vec<u8> {
    let body = match volume {
        None => vint(0),
        Some(0) => vint(0x0001),
        Some(n) => {
            let mut b = vint(0x0003);
            b.extend(vint(n));
            b
        }
    };
    block5(1, 0, &body, None)
}

fn end5(next: bool) -> Vec<u8> {
    block5(5, 0, &vint(u64::from(next)), None)
}

/// One stored fragment of `name`, `unpacked` bytes in all; `crc` is the
/// header's CRC32 field, absent when `None`.
fn fragment5(
    name: &[u8],
    unpacked: u64,
    before: bool,
    after: bool,
    crc: Option<u32>,
    data: &[u8],
) -> Vec<u8> {
    let mut body = vint(if crc.is_some() { 0x0004 } else { 0 });
    body.extend(vint(unpacked));
    body.extend(vint(0o644)); // attributes
    if let Some(c) = crc {
        body.extend_from_slice(&c.to_le_bytes());
    }
    body.extend(vint(0)); // stored, version 0
    body.extend(vint(1)); // Unix
    body.extend(vint(name.len() as u64));
    body.extend_from_slice(name);
    let flags = if before { 0x0008 } else { 0 } | if after { 0x0010 } else { 0 };
    let mut b = block5(2, flags, &body, Some(data.len() as u64));
    b.extend_from_slice(data);
    b
}

// ---------------------------------------------------------------------
// Sinks.

/// What one member delivered, written through a counting writer.
#[derive(Default)]
struct Counted {
    bytes: u64,
    excess_marker: bool,
}

struct Counter(Arc<Mutex<Counted>>);

impl Write for Counter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut c = self.0.lock().unwrap();
        c.bytes += buf.len() as u64;
        c.excess_marker |= buf.contains(&0xBB);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Writes every member to a counter and keeps each close's verdict.
#[derive(Default)]
struct Tally {
    counted: Arc<Mutex<Counted>>,
    closed: Mutex<Vec<(String, Option<bool>)>>,
}

impl Tally {
    fn close(&self, member: &MemberInfo<'_>, outcome: &MemberOutcome) {
        self.closed
            .lock()
            .unwrap()
            .push((member.name_lossy().into_owned(), outcome.checksum_ok));
    }
}

impl Sink for Tally {
    type Out = Counter;
    fn open(&mut self, m: &MemberInfo<'_>) -> Result<Disposition<Counter>> {
        if m.is_directory || m.redirection.is_some() {
            return Ok(Disposition::Verify);
        }
        Ok(Disposition::Write(Counter(self.counted.clone())))
    }
    fn close(&mut self, m: &MemberInfo<'_>, _: Option<Counter>, o: &MemberOutcome) -> Result<()> {
        Tally::close(self, m, o);
        Ok(())
    }
}

impl ParallelSink for Tally {
    type Out = Counter;
    fn open(&self, m: &MemberInfo<'_>) -> Result<Disposition<Counter>> {
        if m.is_directory || m.redirection.is_some() {
            return Ok(Disposition::Verify);
        }
        Ok(Disposition::Write(Counter(self.counted.clone())))
    }
    fn close(&self, m: &MemberInfo<'_>, _: Option<Counter>, o: &MemberOutcome) -> Result<()> {
        Tally::close(self, m, o);
        Ok(())
    }
}

fn is_window_refusal(e: &rarkit::Error, limit: u64) -> bool {
    matches!(
        e.kind(),
        ErrorKind::LimitExceeded { resource: Resource::Window, limit: l, .. } if *l == limit
    )
}

/// `extract` through the sequential driver at widths 1 and 4, and through
/// the pool at width 2: each arm's answer.
fn every_driver(
    volumes: &[Vec<u8>],
    options: &ReadOptions,
) -> Vec<(String, Result<rarkit::ExtractReport>)> {
    let mut out = Vec::new();
    for width in [1, 4] {
        let opts = options.clone().with_workers(Some(width));
        let mut sink = Tally::default();
        let got = extract(arcs(volumes.to_vec()), &opts, &mut sink, &mut ());
        out.push((format!("extract, width {width}"), got));
    }
    let sink = Tally::default();
    let got = extract_parallel(arcs(volumes.to_vec()), options, &sink, 2);
    out.push(("extract_parallel, 2".to_owned(), got));
    out
}

// ---------------------------------------------------------------------
// READ-1

fn text(len: usize) -> Vec<u8> {
    let words = [&b"alpha "[..], b"beta ", b"gamma ", b"delta\n", b"epsilon "];
    let mut out = Vec::with_capacity(len + 8);
    let mut seed = 0x2545_F491u32;
    while out.len() < len {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        out.extend_from_slice(words[seed as usize % words.len()]);
    }
    out.truncate(len);
    out
}

fn rar3(data: &[u8], dictionary: u64) -> Vec<u8> {
    let options = WriteOptions {
        format: WriteFormat::Rar4(Rar4Version::V30),
        filters: rarkit::FilterPolicy::Off,
        method: WriteMethod::Compressed {
            level: 3,
            dictionary: Some(dictionary),
        },
        ..WriteOptions::default()
    };
    let mut w = Writer::new(options).unwrap();
    w.add(MemberSpec {
        name: b"m.txt",
        payload: Payload::Bytes(data),
        mtime: None,
        attributes: 0x20,
        host_os: HostOs::Windows,
        is_directory: false,
    })
    .unwrap();
    let mut out = Vec::new();
    w.finish_into(&mut out).unwrap();
    out
}

/// `archive` with every file header declaring the dictionary `65,536 <<
/// bits` (flag bits 5 to 7, spec F 3.3.5), its checksum stamped again:
/// the writer declares no more than a member's size needs.
fn declare4(mut archive: Vec<u8>, bits: u16) -> Vec<u8> {
    let mut at = MARK4.len();
    while at + 7 <= archive.len() {
        let kind = archive[at + 2];
        let mut flags = u16::from_le_bytes([archive[at + 3], archive[at + 4]]);
        let size = usize::from(u16::from_le_bytes([archive[at + 5], archive[at + 6]]));
        let data = if flags & 0x8000 != 0 {
            u32::from_le_bytes(archive[at + 7..at + 11].try_into().unwrap()) as usize
        } else {
            0
        };
        if kind == 0x74 {
            flags = (flags & !0x00E0) | (bits << 5);
            archive[at + 3..at + 5].copy_from_slice(&flags.to_le_bytes());
            let crc = crc32fast::hash(&archive[at + 2..at + size]) as u16;
            archive[at..at + 2].copy_from_slice(&crc.to_le_bytes());
        }
        at += size + data;
    }
    archive
}

fn with_window(max_window: u64) -> ReadOptions {
    let policy = MemoryPolicy {
        max_window,
        ..MemoryPolicy::default()
    };
    ReadOptions::default().with_memory(policy)
}

#[test]
fn read1_a_rar3_member_needing_more_than_max_window_is_refused() {
    let data = text(600_000);
    let archive = declare4(rar3(&data, 4 << 20), 6);
    let options = with_window(128 << 10);
    for (arm, got) in every_driver(&[archive], &options) {
        let e = got.expect_err(&arm);
        assert!(is_window_refusal(&e, 128 << 10), "{arm}: {e:?}");
        // What it NEEDS: its own size, under the 4 MiB it declares.
        assert!(
            matches!(
                e.kind(),
                ErrorKind::LimitExceeded {
                    needed: 600_000,
                    ..
                }
            ),
            "{arm}: {e:?}"
        );
    }
}

#[test]
fn read1_a_small_rar3_member_is_admitted_on_its_need_and_holds_no_more() {
    // A member of 20,000 bytes declaring 4 MiB needs 20,000 (spec F 4.2):
    // admitted under 128 KiB, and its window is that need, not the 4 MiB
    // the policy would refuse.
    let data = text(20_000);
    let archive = declare4(rar3(&data, 4 << 20), 6);
    let declared = Archive::open(Arc::new(archive.clone()), &ReadOptions::default()).unwrap();
    assert!(matches!(
        declared.members().next().unwrap().method,
        rarkit::Method::Compressed {
            dictionary: 0x40_0000,
            ..
        }
    ));
    let mut sink = Tally::default();
    let report = extract(
        arcs(vec![archive]),
        &with_window(128 << 10).with_workers(Some(1)),
        &mut sink,
        &mut (),
    )
    .expect("admitted on its need");
    assert_eq!(report.bytes, 20_000);
    assert_eq!(
        *sink.closed.lock().unwrap(),
        [("m.txt".to_owned(), Some(true))]
    );
    assert!(
        report.peak_working_memory < 4 << 20,
        "held {} under a 128 KiB window",
        report.peak_working_memory
    );
}

#[test]
fn read1_from_limit_holds_a_later_volumes_window() {
    // Volume 0 holds a small member at 128 KiB, volume 1 one that needs
    // 2.2 MB under 4 MiB. `from_limit(2 MiB)` admits the first volume, and
    // the second's member is refused where it is met.
    let small = file_blocks4(&rar3(&text(20_000), 128 << 10)).remove(0);
    let large = file_blocks4(&rar3(&text(2_200_000), 4 << 20)).remove(0);
    let mut vol0 = MARK4.to_vec();
    vol0.extend(main4(0x0001 | 0x0100));
    vol0.extend(&small);
    vol0.extend(end4(true, Some(0)));
    let mut vol1 = MARK4.to_vec();
    vol1.extend(main4(0x0001));
    vol1.extend(&large);
    vol1.extend(end4(false, Some(1)));
    let options = ReadOptions::default().with_memory(MemoryPolicy::from_limit(2 << 20));
    for (arm, got) in every_driver(&[vol0, vol1], &options) {
        let e = got.expect_err(&arm);
        assert!(
            matches!(e.kind(), ErrorKind::LimitExceeded { .. }),
            "{arm}: {e:?}"
        );
    }
}

#[test]
fn read1_rar15_rar20_and_rar13_members_are_held_to_max_window() {
    // RAR 1.5: 4 MiB of text, a 64 KiB window.
    let l15 = fixture("fixtures/large-rar15/archives/l15_txt.rar");
    for (arm, got) in every_driver(std::slice::from_ref(&l15), &with_window(32 << 10)) {
        let e = got.expect_err(&arm);
        assert!(is_window_refusal(&e, 32 << 10), "RAR 1.5 {arm}: {e:?}");
    }
    for (arm, got) in every_driver(&[l15], &with_window(64 << 10)) {
        got.unwrap_or_else(|e| panic!("RAR 1.5 {arm} at 64 KiB: {e:?}"));
    }
    // RAR 2.0: 80,000 bytes under a declared 64 KiB.
    let r20 = fixture("fixtures/rar20-dictionary/archives/genuine-rar250-m3.rar");
    for (arm, got) in every_driver(std::slice::from_ref(&r20), &with_window(32 << 10)) {
        let e = got.expect_err(&arm);
        assert!(is_window_refusal(&e, 32 << 10), "RAR 2.0 {arm}: {e:?}");
    }
    for (arm, got) in every_driver(&[r20], &with_window(64 << 10)) {
        got.unwrap_or_else(|e| panic!("RAR 2.0 {arm} at 64 KiB: {e:?}"));
    }
    // RAR 1.3: members of 700 and 300 bytes; a window of 512 refuses the
    // first and a window of 64 KiB admits both.
    let r13 = fixture("fixtures/legacy/archives/d140_m3.rar");
    for (arm, got) in every_driver(std::slice::from_ref(&r13), &with_window(512)) {
        let e = got.expect_err(&arm);
        assert!(is_window_refusal(&e, 512), "RAR 1.3 {arm}: {e:?}");
    }
    for (arm, got) in every_driver(&[r13], &with_window(64 << 10)) {
        got.unwrap_or_else(|e| panic!("RAR 1.3 {arm} at 64 KiB: {e:?}"));
    }
}

// ---------------------------------------------------------------------
// READ-2

#[test]
fn read2_a_packed_size_near_u64_max_writes_nothing_past_the_member() {
    // 16 MiB and 1 KiB, over the wide read's floor: 512 bytes in volume 0
    // and the rest in volume 1, whose header declares a packed size of
    // `u64::MAX - 200` and whose data area runs on into 8 KiB of 0xBB.
    const UNPACKED: u64 = (16 << 20) + 1024;
    let data = vec![0xAAu8; UNPACKED as usize];
    let crc = crc32fast::hash(&data);
    let first = File4 {
        flags: 0x0002,
        packed: 512,
        unpacked: UNPACKED,
        crc: crc32fast::hash(&data[..512]),
        ..stored4(b"big.bin", &data)
    };
    let second = File4 {
        flags: 0x0001,
        packed: u64::MAX - 200,
        unpacked: UNPACKED,
        crc,
        ..stored4(b"big.bin", &data)
    };
    let mut vol0 = MARK4.to_vec();
    vol0.extend(main4(0x0001 | 0x0100));
    vol0.extend(file4(&first));
    vol0.extend_from_slice(&data[..512]);
    vol0.extend(end4(true, Some(0)));
    let mut vol1 = MARK4.to_vec();
    vol1.extend(main4(0x0001));
    vol1.extend(file4(&second));
    vol1.extend_from_slice(&data[512..]);
    vol1.extend(std::iter::repeat_n(0xBBu8, 8192));
    vol1.extend(end4(false, Some(1)));
    let volumes = [vol0, vol1];
    for width in [1, 4] {
        let opts = ReadOptions::default().with_workers(Some(width));
        let mut sink = Tally::default();
        // Whatever the verdict, the member's bytes and no more.
        let _ = extract(arcs(volumes.to_vec()), &opts, &mut sink, &mut ());
        let counted = sink.counted.lock().unwrap();
        assert!(
            counted.bytes <= UNPACKED,
            "width {width}: {} bytes",
            counted.bytes
        );
        assert!(
            !counted.excess_marker,
            "width {width}: bytes past the member"
        );
    }
    let sink = Tally::default();
    let _ = extract_parallel(arcs(volumes.to_vec()), &ReadOptions::default(), &sink, 4);
    let counted = sink.counted.lock().unwrap();
    assert!(counted.bytes <= UNPACKED, "pool: {} bytes", counted.bytes);
    assert!(!counted.excess_marker, "pool: bytes past the member");
}

// ---------------------------------------------------------------------
// READ-7

fn three_fragments(middle_crc: bool) -> Vec<Vec<u8>> {
    let data = b"hello world!";
    let parts: [&[u8]; 3] = [&data[..4], &data[4..8], &data[8..]];
    let crc = |b: &[u8]| Some(crc32fast::hash(b));
    let mut vols = Vec::new();
    for (i, part) in parts.iter().enumerate() {
        let mut v = MARK5.to_vec();
        v.extend(main5(Some(i as u64)));
        let field = match i {
            2 => crc(data),
            1 if !middle_crc => None,
            _ => crc(part),
        };
        v.extend(fragment5(b"three.txt", 12, i > 0, i < 2, field, part));
        v.extend(end5(i < 2));
        vols.push(v);
    }
    vols
}

#[test]
fn read7_strict_refuses_a_middle_fragment_with_no_crc32() {
    let strict = ReadOptions::default().with_split_check(SplitCheck::Strict);
    for (arm, got) in every_driver(&three_fragments(false), &strict) {
        let e = got.expect_err(&arm);
        assert!(
            matches!(e.kind(), ErrorKind::Corrupt(Corruption::VolumeSet)),
            "{arm}: {e:?}"
        );
        assert_eq!(e.volume(), Some(1), "{arm}");
    }
    // Streaming reads it, and Strict reads a set whose fields are all
    // there.
    let streaming = ReadOptions::default().with_split_check(SplitCheck::Streaming);
    for (arm, got) in every_driver(&three_fragments(false), &streaming) {
        got.unwrap_or_else(|e| panic!("streaming {arm}: {e:?}"));
    }
    for (arm, got) in every_driver(&three_fragments(true), &strict) {
        got.unwrap_or_else(|e| panic!("strict, whole {arm}: {e:?}"));
    }
}

// ---------------------------------------------------------------------
// READ-8

/// The donor's blocks (`comment_crypt_compressed/make.sh`), its member
/// header turned into a `CMT` service header: same layout, type 3.
fn compressed_enciphered_comment() -> Vec<u8> {
    let donor = std::fs::read(format!(
        "{}/tests/comment_crypt_compressed/donor.rar",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let mut out = donor[..MARK5.len()].to_vec();
    let mut at = MARK5.len();
    while at < donor.len() {
        // CRC32, then the header size and type as vints.
        let mut p = at + 4;
        let read_vint = |p: &mut usize| {
            let mut n = 0u64;
            let mut shift = 0;
            loop {
                let b = donor[*p];
                *p += 1;
                n |= u64::from(b & 0x7F) << shift;
                shift += 7;
                if b & 0x80 == 0 {
                    return n;
                }
            }
        };
        let size = read_vint(&mut p) as usize;
        let fields = p;
        let kind = read_vint(&mut p);
        let flags = read_vint(&mut p);
        if flags & 0x0001 != 0 {
            read_vint(&mut p);
        }
        let data = if flags & 0x0002 != 0 {
            read_vint(&mut p) as usize
        } else {
            0
        };
        let end = fields + size + data;
        let mut block = donor[at..end].to_vec();
        if kind == 2 {
            block[fields - at] = 3;
            let crc = crc32fast::hash(&block[4..fields - at + size]);
            block[..4].copy_from_slice(&crc.to_le_bytes());
        }
        out.extend(block);
        at = end;
    }
    out
}

#[test]
fn read8_an_enciphered_compressed_comment_is_read() {
    let archive = compressed_enciphered_comment();
    let options = ReadOptions::default().with_password(Some(Password::from("secret")));
    let opened = Archive::open(Arc::new(archive.clone()), &options).unwrap();
    assert_eq!(opened.comment(), Some(&b"hello world!"[..]));
    // A wrong password keys nothing: no comment, and no error.
    let wrong = ReadOptions::default().with_password(Some(Password::from("wrong")));
    let opened = Archive::open(Arc::new(archive), &wrong).unwrap();
    assert_eq!(opened.comment(), None);
}

// ---------------------------------------------------------------------
// READ-9

fn link4(name: &[u8], target: &[u8]) -> Vec<u8> {
    let mut a = MARK4.to_vec();
    a.extend(main4(0));
    a.extend(file4(&File4 {
        host: 3,
        attributes: 0o120777,
        ..stored4(name, target)
    }));
    a.extend_from_slice(target);
    a.extend(end4(false, None));
    a
}

#[test]
fn read9_a_rar4_link_with_an_empty_target_is_corrupt() {
    for (arm, got) in every_driver(&[link4(b"empty", b"")], &ReadOptions::default()) {
        let e = got.expect_err(&arm);
        assert!(
            matches!(e.kind(), ErrorKind::Corrupt(Corruption::Redirection)),
            "{arm}: {e:?}"
        );
    }
    for (arm, got) in every_driver(&[link4(b"good", b"dest.txt")], &ReadOptions::default()) {
        got.unwrap_or_else(|e| panic!("{arm}: {e:?}"));
    }
}

// ---------------------------------------------------------------------
// 18 Nov #7

#[test]
fn a_rar4_continuation_volume_on_a_member_boundary_is_not_the_first() {
    let a = b"first member";
    let b = b"second member";
    let mut vol0 = MARK4.to_vec();
    vol0.extend(main4(0x0001 | 0x0100));
    vol0.extend(file4(&stored4(b"a.txt", a)));
    vol0.extend_from_slice(a);
    vol0.extend(end4(true, Some(0)));
    let mut vol1 = MARK4.to_vec();
    vol1.extend(main4(0x0001));
    vol1.extend(file4(&stored4(b"b.txt", b)));
    vol1.extend_from_slice(b);
    vol1.extend(end4(false, Some(1)));
    let v0 = Archive::open(Arc::new(vol0), &ReadOptions::default())
        .unwrap()
        .volume();
    let v1 = Archive::open(Arc::new(vol1.clone()), &ReadOptions::default())
        .unwrap()
        .volume();
    assert!(v0.is_first && v0.number == Some(0), "{v0:?}");
    assert!(!v1.is_first && v1.number == Some(1), "{v1:?}");

    // With no number anywhere (case 3), the first member's flag decides,
    // and a volume that starts on a boundary reads as a first.
    let mut dos = MARK4.to_vec();
    dos.extend(main4(0x0001));
    dos.extend(file4(&stored4(b"b.txt", b)));
    dos.extend_from_slice(b);
    let v = Archive::open(Arc::new(dos), &ReadOptions::default())
        .unwrap()
        .volume();
    assert!(v.is_first, "{v:?}");
}

// ---------------------------------------------------------------------
// 18 Nov #10 and #11

/// A source over `bytes` that sets `cancel` once it has served `after`
/// reads, and fails every read STARTING at `fail_at`.
struct Rigged {
    bytes: Vec<u8>,
    reads: AtomicUsize,
    after: usize,
    cancel: Arc<AtomicBool>,
    fail_at: Option<u64>,
}

impl RangeSource for Rigged {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if self.reads.fetch_add(1, Ordering::SeqCst) + 1 >= self.after {
            self.cancel.store(true, Ordering::SeqCst);
        }
        if Some(offset) == self.fail_at {
            return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "rigged"));
        }
        self.bytes.as_slice().read_at(offset, buf)
    }
    fn available(&self) -> u64 {
        self.bytes.len() as u64
    }
    fn len(&self) -> Option<u64> {
        Some(self.bytes.len() as u64)
    }
}

/// An archive with a stored comment and a member, and where the
/// comment's data area starts.
fn commented() -> (Vec<u8>, u64) {
    let text = b"a comment\0";
    let mut a = MARK5.to_vec();
    a.extend(main5(None));
    let mut body = vint(0x0004);
    body.extend(vint(text.len() as u64));
    body.extend(vint(0));
    body.extend_from_slice(&crc32fast::hash(text).to_le_bytes());
    body.extend(vint(0));
    body.extend(vint(1));
    body.extend(vint(3));
    body.extend_from_slice(b"CMT");
    a.extend(block5(3, 0, &body, Some(text.len() as u64)));
    let at = a.len() as u64;
    a.extend_from_slice(text);
    a.extend(fragment5(
        b"f.txt",
        3,
        false,
        false,
        Some(crc32fast::hash(b"abc")),
        b"abc",
    ));
    a.extend(end5(false));
    (a, at)
}

#[test]
fn archive_open_answers_cancel() {
    let (bytes, _) = commented();
    // The control: it opens, with its comment.
    let opened = Archive::open(Arc::new(bytes.clone()), &ReadOptions::default()).unwrap();
    assert_eq!(opened.comment(), Some(&b"a comment"[..]));
    // Cancelled before the open, and cancelled during its walk.
    for after in [0, 2] {
        let cancel = Arc::new(AtomicBool::new(after == 0));
        let source = Rigged {
            bytes: bytes.clone(),
            reads: AtomicUsize::new(0),
            after: if after == 0 { usize::MAX } else { after },
            cancel: cancel.clone(),
            fail_at: None,
        };
        let options = ReadOptions::default().with_cancel(Some(cancel));
        let e = Archive::open(Arc::new(source), &options).expect_err("cancelled");
        assert!(
            matches!(e.kind(), ErrorKind::Cancelled),
            "after {after}: {e:?}"
        );
    }
}

#[test]
fn a_source_error_fetching_the_comment_fails_the_open() {
    let (bytes, at) = commented();
    let source = Rigged {
        bytes,
        reads: AtomicUsize::new(0),
        after: usize::MAX,
        cancel: Arc::new(AtomicBool::new(false)),
        fail_at: Some(at),
    };
    let e = Archive::open(Arc::new(source), &ReadOptions::default()).expect_err("source failed");
    assert!(
        matches!(e.kind(), ErrorKind::Source(io) if io.kind() == io::ErrorKind::ConnectionAborted),
        "{e:?}"
    );
}
