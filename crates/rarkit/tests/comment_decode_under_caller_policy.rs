//! Spec I 4.2 (Budget) and spec F 3.2.9 S5 and 3.3.9: an archive comment
//! is decoded under the CALLER'S memory policy, as a member is.
//!
//! The archive here is about 150 bytes: a RAR 4 container (spec F 3.3)
//! whose `CMT` service block (3.3.3 B3) is method 0x33, unpack version 29,
//! and whose packed bytes start a PPMd block asking for a 256 MiB model
//! (spec I 3.2: flags byte 0xE7 with the memory byte 0xFF). Under
//! `MemoryPolicy::from_limit(16 MiB)` the open must never request an
//! allocation past that budget. What the open returns is spec F's: a
//! comment that cannot be decoded within `MemoryPolicy` is `None` and
//! never fails the open (3.2.9, its "Required" paragraph; 3.3.9).
//!
//! A member carrying the same stream is the control: it is refused by name,
//! `LimitExceeded { TextModel }`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Arc;

use rarkit::{
    extract, Archive, Disposition, ErrorKind, MemberInfo, MemoryPolicy, RangeSource, ReadOptions,
    Resource, Result, Sink,
};

thread_local! {
    static LARGEST: Cell<usize> = const { Cell::new(0) };
    static WATCHING: Cell<bool> = const { Cell::new(false) };
}

struct Largest;

impl Largest {
    fn note(size: usize) {
        if WATCHING.try_with(Cell::get).unwrap_or(false) {
            let _ = LARGEST.try_with(|c| c.set(c.get().max(size)));
        }
    }
}

#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Largest {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        Largest::note(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        Largest::note(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        Largest::note(size);
        unsafe { System.realloc(ptr, layout, size) }
    }
}

#[global_allocator]
static ALLOCATOR: Largest = Largest;

/// Run `body` and return the largest single allocation it requested on
/// this thread.
fn largest<T>(body: impl FnOnce() -> T) -> (T, usize) {
    LARGEST.with(|c| c.set(0));
    WATCHING.with(|c| c.set(true));
    let value = body();
    WATCHING.with(|c| c.set(false));
    (value, LARGEST.with(Cell::get))
}

const BUDGET: u64 = 16 << 20;

/// A PPMd block header (spec I 3.2): flags 0xE7 (a PPM block, a new model
/// whose memory byte follows, order code 7), memory byte 0xFF (256 MiB),
/// the escape byte, then the range decoder's four bytes.
const HOSTILE_PPM: &[u8] = &[0xE7, 0xFF, 0xFF, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0];

/// What the stream claims to unpack to: inside every comment limit, so the
/// size checks before the decode do not decide the row.
const DECLARED: u32 = 1_000;

/// Spec F 3.3.1: the checksum is the low half of the CRC32 over everything
/// after the checksum field; the size field is filled in here.
fn stamp(mut header: Vec<u8>) -> Vec<u8> {
    let size = header.len() as u16;
    header[5..7].copy_from_slice(&size.to_le_bytes());
    let check = crc32fast::hash(&header[2..]) as u16;
    header[..2].copy_from_slice(&check.to_le_bytes());
    header
}

/// A block in the file header layout (spec F 3.3.5), of type `kind`,
/// carrying `packed` as its data area.
fn file_layout(kind: u8, name: &[u8], packed: &[u8], unpacked: u32, crc: u32) -> Vec<u8> {
    let mut header = vec![0, 0, kind];
    // 0x8000: the additional size (the data area) follows.
    header.extend_from_slice(&0x8000u16.to_le_bytes());
    header.extend_from_slice(&[0, 0]);
    header.extend_from_slice(&(packed.len() as u32).to_le_bytes());
    header.extend_from_slice(&unpacked.to_le_bytes());
    header.push(2);
    header.extend_from_slice(&crc.to_le_bytes());
    header.extend_from_slice(&0x5A21_0000u32.to_le_bytes());
    header.push(29);
    header.push(0x33);
    header.extend_from_slice(&(name.len() as u16).to_le_bytes());
    header.extend_from_slice(&0x20u32.to_le_bytes());
    header.extend_from_slice(name);
    let mut out = stamp(header);
    out.extend_from_slice(packed);
    out
}

/// The RAR 4 archive: main header, the `CMT` block, optionally a member
/// with the same stream, the end block.
fn archive(with_member: bool) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x00".to_vec();
    let mut main = vec![0, 0, 0x73, 0, 0, 0, 0];
    main.extend_from_slice(&[0; 6]);
    out.extend_from_slice(&stamp(main));
    out.extend_from_slice(&file_layout(0x7A, b"CMT", HOSTILE_PPM, DECLARED, 0));
    if with_member {
        out.extend_from_slice(&file_layout(0x74, b"m.txt", HOSTILE_PPM, DECLARED, 0));
    }
    out.extend_from_slice(&stamp(vec![0, 0, 0x7B, 0x00, 0x40, 0, 0]));
    out
}

fn options() -> ReadOptions {
    let mut opts = ReadOptions::default();
    opts.memory = MemoryPolicy::from_limit(BUDGET);
    opts
}

#[test]
fn the_hostile_comment_archive_is_small() {
    assert!(archive(false).len() <= 150, "{}", archive(false).len());
}

/// Spec I 4.2: the model is judged against the caller's budget before it
/// is allocated, for a comment as for a member. Spec F 3.2.9: the comment
/// is then `None` and the open does not fail.
#[test]
fn a_comment_is_decoded_under_the_callers_budget() {
    let bytes = archive(false);
    let (opened, big) =
        largest(|| Archive::open(Arc::new(bytes) as Arc<dyn RangeSource>, &options()));
    let archive = opened.expect("a comment never fails the open (spec F 3.2.9, 3.3.9)");
    assert!(
        big as u64 <= BUDGET,
        "the open requested one allocation of {big} bytes under a budget of {BUDGET}"
    );
    assert_eq!(archive.comment(), None);
}

struct Verify;

impl Sink for Verify {
    type Out = Vec<u8>;

    fn open(&mut self, _member: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        Ok(Disposition::Verify)
    }
}

/// The control: a member with the same stream is refused by name under
/// the same budget, without the allocation.
#[test]
fn a_member_with_the_same_stream_is_refused_by_name() {
    let bytes = archive(true);
    let sources: Vec<Arc<dyn RangeSource>> = vec![Arc::new(bytes)];
    let (run, big) = largest(|| extract(sources, &options(), &mut Verify, &mut ()));
    let err = run.expect_err("the member's model is over the budget");
    assert!(
        matches!(
            err.kind(),
            ErrorKind::LimitExceeded {
                resource: Resource::TextModel,
                ..
            }
        ),
        "{err}"
    );
    assert!(big as u64 <= BUDGET, "{big} bytes requested");
}
