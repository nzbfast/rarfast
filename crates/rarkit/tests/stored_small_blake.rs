//! Small BLAKE2sp members of a stored write: the digest is taken one-shot
//! over bytes already in the copy buffer, before the header, so no
//! streaming state (and its 525,312-byte stage) is built and no header is
//! corrected afterwards.
//!
//! Every arrangement must write the SAME bytes as the output that cannot
//! seek (`finish_into`, which holds the header until the digest is known
//! and never takes the pre-header path), and read back with a good
//! checksum:
//!
//! - payload kinds Bytes, Reader and Seekable;
//! - `finish_seek`, `finish_into` and `finish_volumes`;
//! - plain, password and encrypted headers;
//! - sizes about every block edge and about `COPY_CHUNK`;
//! - a declared CRC32 (right and wrong) and bad lengths;
//! - an encrypted member split over 64 KiB volumes;
//! - no large allocation per member.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::Cursor;
use std::sync::Arc;

use rarkit::{
    extract, ChecksumKind, Disposition, Entropy, HostOs, MemberInfo, MemberOutcome, MemberSpec,
    Password, Payload, RangeSource, ReadOptions, Result, Sink, WriteMethod, WriteOptions, Writer,
};

thread_local! {
    static BIG: Cell<u64> = const { Cell::new(0) };
    static COUNTING: Cell<bool> = const { Cell::new(false) };
}

struct Counting;

/// A stage is over 500,000 bytes; nothing else the small shape owns is
/// within a quarter of that.
const STAGE: usize = 500_000;

fn note(size: usize) {
    if size >= STAGE && COUNTING.try_with(Cell::get).unwrap_or(false) {
        let _ = BIG.try_with(|c| c.set(c.get() + 1));
    }
}

#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        note(size);
        unsafe { System.realloc(ptr, layout, size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

const PASSWORD: &str = "small-blake";
const COPY_CHUNK: usize = 1 << 20;

fn body(len: usize, seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(2_654_435_761).max(1);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Bytes,
    Reader,
    Seekable,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Out {
    Seek,
    Into,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Crypt {
    Clear,
    Password,
    Headers,
}

fn options(checksum: ChecksumKind, crypt: Crypt, workers: usize) -> WriteOptions {
    WriteOptions {
        method: WriteMethod::Stored,
        checksum,
        password: (crypt != Crypt::Clear).then(|| Password::new(PASSWORD)),
        encrypt_headers: crypt == Crypt::Headers,
        entropy: Entropy::Seeded([5u8; 32]),
        workers: Some(workers),
        host_os: HostOs::Unix,
        ..WriteOptions::default()
    }
}

struct Verify {
    members: u64,
}

impl Sink for Verify {
    type Out = Vec<u8>;
    fn open(&mut self, _m: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        Ok(Disposition::Verify)
    }
    fn close(&mut self, _m: &MemberInfo<'_>, _o: Option<Vec<u8>>, o: &MemberOutcome) -> Result<()> {
        assert_eq!(o.checksum_ok, Some(true));
        self.members += 1;
        Ok(())
    }
}

fn check(set: &[Vec<u8>], crypt: Crypt, members: u64) {
    let sources: Vec<Arc<dyn RangeSource>> = set
        .iter()
        .map(|v| Arc::new(v.clone()) as Arc<dyn RangeSource>)
        .collect();
    let read = ReadOptions::default()
        .with_password((crypt != Crypt::Clear).then(|| Password::new(PASSWORD)));
    let mut sink = Verify { members: 0 };
    extract(sources, &read, &mut sink, &mut ()).expect("reads back");
    assert_eq!(sink.members, members);
}

/// One archive of `bodies`, each from a payload of `kind`, `declared` as
/// the caller's CRC32 on Reader and Seekable members, `lie` added to each
/// stated size.
fn write(
    options: WriteOptions,
    kind: Kind,
    out: Out,
    bodies: &[Vec<u8>],
    declared: Option<fn(&[u8]) -> u32>,
    lie: i64,
) -> Result<Vec<u8>> {
    let names: Vec<Vec<u8>> = (0..bodies.len())
        .map(|i| format!("m{i}.bin").into_bytes())
        .collect();
    let mut readers: Vec<Cursor<Vec<u8>>> = bodies.iter().cloned().map(Cursor::new).collect();
    let mut writer = Writer::new(options).expect("options");
    for ((reader, name), data) in readers.iter_mut().zip(&names).zip(bodies) {
        let size = (data.len() as i64 + lie) as u64;
        let crc32 = declared.map(|f| f(data));
        let payload = match kind {
            Kind::Bytes => Payload::Bytes(data),
            Kind::Reader => Payload::Reader {
                reader,
                size,
                crc32,
            },
            Kind::Seekable => Payload::Seekable {
                reader,
                size,
                crc32,
            },
        };
        writer.add(MemberSpec {
            name,
            payload,
            mtime: None,
            attributes: 0,
            host_os: HostOs::Unix,
            is_directory: false,
        })?;
    }
    let mut bytes = Vec::new();
    match out {
        Out::Seek => {
            let mut cursor = Cursor::new(Vec::new());
            writer.finish_seek(&mut cursor)?;
            bytes = cursor.into_inner();
        }
        Out::Into => {
            writer.finish_into(&mut bytes)?;
        }
    }
    Ok(bytes)
}

const SIZES: [usize; 15] = [
    0,
    1,
    63,
    64,
    65,
    511,
    512,
    513,
    1023,
    1024,
    1025,
    COPY_CHUNK - 1,
    COPY_CHUNK,
    COPY_CHUNK + 1,
    4096,
];

#[test]
fn every_payload_kind_and_output_writes_the_same_bytes() {
    for crypt in [Crypt::Clear, Crypt::Password, Crypt::Headers] {
        for workers in [1, 4] {
            let o = || options(ChecksumKind::Blake2sp, crypt, workers);
            let bodies: Vec<Vec<u8>> = SIZES
                .iter()
                .enumerate()
                .map(|(i, &n)| body(n, i as u32 + 1))
                .collect();
            // The output that cannot seek never takes the pre-header path.
            let golden = write(o(), Kind::Bytes, Out::Into, &bodies, None, 0).expect("golden");
            check(std::slice::from_ref(&golden), crypt, SIZES.len() as u64);
            for kind in [Kind::Bytes, Kind::Reader, Kind::Seekable] {
                for out in [Out::Seek, Out::Into] {
                    let got = write(o(), kind, out, &bodies, None, 0).expect("write");
                    assert!(
                        got == golden,
                        "{kind:?} {out:?} {crypt:?} workers {workers} differs"
                    );
                }
            }
        }
    }
}

#[test]
fn each_size_alone_matches_the_output_that_cannot_seek() {
    for &n in &SIZES {
        let bodies = vec![body(n, 7)];
        for crypt in [Crypt::Clear, Crypt::Headers] {
            let o = || options(ChecksumKind::Blake2sp, crypt, 1);
            let golden = write(o(), Kind::Reader, Out::Into, &bodies, None, 0).expect("golden");
            for kind in [Kind::Bytes, Kind::Reader, Kind::Seekable] {
                let got = write(o(), kind, Out::Seek, &bodies, None, 0).expect("write");
                assert!(got == golden, "{n} bytes {kind:?} {crypt:?}");
            }
            check(&[golden], crypt, 1);
        }
    }
}

#[test]
fn crc32_members_are_unchanged_by_the_blake_path() {
    let bodies: Vec<Vec<u8>> = SIZES.iter().map(|&n| body(n, 3)).collect();
    let o = || options(ChecksumKind::Crc32, Crypt::Clear, 1);
    let golden = write(o(), Kind::Reader, Out::Into, &bodies, None, 0).expect("golden");
    for kind in [Kind::Bytes, Kind::Reader, Kind::Seekable] {
        let got = write(o(), kind, Out::Seek, &bodies, None, 0).expect("write");
        assert!(got == golden, "{kind:?}");
    }
    check(&[golden], Crypt::Clear, SIZES.len() as u64);
}

fn crc(data: &[u8]) -> u32 {
    rarkit::checksum::crc32(data)
}

fn wrong_crc(data: &[u8]) -> u32 {
    crc(data) ^ 1
}

#[test]
fn a_declared_crc32_is_checked_and_a_wrong_one_is_refused() {
    let bodies: Vec<Vec<u8>> = [1usize, 4096, 70_000].iter().map(|&n| body(n, 9)).collect();
    for checksum in [ChecksumKind::Crc32, ChecksumKind::Blake2sp] {
        let o = || options(checksum, Crypt::Clear, 1);
        let plain = write(o(), Kind::Reader, Out::Seek, &bodies, None, 0).expect("plain");
        let right = write(o(), Kind::Reader, Out::Seek, &bodies, Some(crc), 0).expect("right");
        assert!(
            right == plain,
            "{checksum:?}: a right declared CRC32 changes bytes"
        );
        if checksum == ChecksumKind::Crc32 {
            for out in [Out::Seek, Out::Into] {
                let wrong = write(o(), Kind::Reader, out, &bodies, Some(wrong_crc), 0);
                assert!(wrong.is_err(), "{checksum:?} {out:?}: a wrong CRC32 passed");
            }
        }
    }
}

#[test]
fn bad_lengths_end_the_same_way_whatever_the_output() {
    let bodies = vec![body(4096, 11)];
    for lie in [1i64, -1] {
        let o = || options(ChecksumKind::Blake2sp, Crypt::Clear, 1);
        let seek = write(o(), Kind::Reader, Out::Seek, &bodies, None, lie);
        let into = write(o(), Kind::Reader, Out::Into, &bodies, None, lie);
        match (seek, into) {
            (Ok(a), Ok(b)) => assert!(a == b, "lie {lie}"),
            (Err(a), Err(b)) => assert_eq!(
                format!("{:?}", a.kind()),
                format!("{:?}", b.kind()),
                "lie {lie}"
            ),
            (a, b) => panic!("lie {lie}: seek {:?}, into {:?}", a.is_ok(), b.is_ok()),
        }
    }
    // A member that is longer than it says it is never passes as whole.
    let long = write(
        options(ChecksumKind::Blake2sp, Crypt::Clear, 1),
        Kind::Reader,
        Out::Seek,
        &bodies,
        None,
        1,
    );
    assert!(
        long.is_err(),
        "a member short of its stated size is Truncated"
    );
}

#[test]
fn an_encrypted_member_split_over_small_volumes_reads_back() {
    for crypt in [Crypt::Password, Crypt::Headers] {
        for kind in [Kind::Bytes, Kind::Reader] {
            let bodies = vec![body(70, 1), body(300_000, 2), body(4096, 3)];
            let mut set: Vec<Vec<u8>> = Vec::new();
            let names = ["a.bin", "b.bin", "c.bin"];
            let mut readers: Vec<Cursor<Vec<u8>>> =
                bodies.iter().cloned().map(Cursor::new).collect();
            let mut opts = options(ChecksumKind::Blake2sp, crypt, 1);
            opts.volume_file_size = Some(64 << 10);
            let mut writer = Writer::new(opts).expect("options");
            for ((reader, name), data) in readers.iter_mut().zip(names).zip(&bodies) {
                let payload = match kind {
                    Kind::Bytes => Payload::Bytes(data),
                    _ => Payload::Reader {
                        reader,
                        size: data.len() as u64,
                        crc32: None,
                    },
                };
                writer
                    .add(MemberSpec {
                        name: name.as_bytes(),
                        payload,
                        mtime: None,
                        attributes: 0,
                        host_os: HostOs::Unix,
                        is_directory: false,
                    })
                    .expect("add");
            }
            writer.finish_volumes(&mut set).expect("volumes");
            assert!(set.len() > 2, "the member was not split");
            check(&set, crypt, 3);
        }
    }
}

#[test]
fn small_blake_members_build_no_streaming_stage() {
    for kind in [Kind::Bytes, Kind::Reader, Kind::Seekable] {
        let bodies: Vec<Vec<u8>> = (0..64).map(|i| body(4096, i + 1)).collect();
        BIG.with(|c| c.set(0));
        COUNTING.with(|c| c.set(true));
        let out = write(
            options(ChecksumKind::Blake2sp, Crypt::Clear, 1),
            kind,
            Out::Seek,
            &bodies,
            None,
            0,
        );
        COUNTING.with(|c| c.set(false));
        out.expect("write");
        // The copy buffer is one such allocation; nothing per member.
        let big = BIG.with(Cell::get);
        assert!(
            big <= 4,
            "{kind:?}: {big} allocations of a stage's size for 64 members"
        );
    }
}
