//! Spec F 4.2 and 4.3 item 2: the member-table budget,
//! `MemoryPolicy::max_member_table`, is the ceiling on EVERYTHING the walk
//! keeps per header, "counted as bytes of table plus names", and "nothing
//! else in the walk allocates per member". So a service header (3.2.9), a
//! BLAKE2sp digest (3.2.6), a redirection record (3.2.6.2) and a version
//! record (3.2.6.4) each count against it, as a member record and its name
//! do.
//!
//! Every archive here is built by hand from spec F 3.2's layouts.

use std::sync::Arc;

use rarkit::{Archive, ErrorKind, RangeSource, ReadOptions, Resource};

const COUNT: usize = 2_000;

fn vint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let low = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(low);
            return;
        }
        out.push(low | 0x80);
    }
}

/// A RAR 5 block (spec F 3.2.2): CRC32, header size, then the fields.
fn block(fields: &[u8], out: &mut Vec<u8>) {
    let mut sized = Vec::new();
    vint(fields.len() as u64, &mut sized);
    sized.extend_from_slice(fields);
    out.extend_from_slice(&crc32fast::hash(&sized).to_le_bytes());
    out.extend_from_slice(&sized);
}

/// One extra record (spec F 3.2.6): its size, its type, its body.
fn record(kind: u64, body: &[u8], out: &mut Vec<u8>) {
    let mut typed = Vec::new();
    vint(kind, &mut typed);
    typed.extend_from_slice(body);
    vint(typed.len() as u64, out);
    out.extend_from_slice(&typed);
}

/// A header of the file layout (type 2, a file; type 3, a service), with
/// no data area, unpacked size 0, stored, and `extra` as its extra area.
fn file_layout(kind: u8, name: &[u8], extra: &[u8], out: &mut Vec<u8>) {
    let mut fields = vec![kind];
    if extra.is_empty() {
        fields.push(0);
    } else {
        // Header flag 0x0001: the extra area size follows.
        fields.push(1);
        vint(extra.len() as u64, &mut fields);
    }
    // File flags, unpacked size, attributes, compression info, host OS.
    fields.extend_from_slice(&[0, 0, 0, 0, 0]);
    vint(name.len() as u64, &mut fields);
    fields.extend_from_slice(name);
    fields.extend_from_slice(extra);
    block(&fields, out);
}

/// What each header of the archive carries.
#[derive(Clone, Copy)]
enum Shape {
    /// Plain file headers.
    Plain,
    /// Service headers of a name no reader knows (3.2.9 S2).
    Service,
    /// File headers each with a BLAKE2sp hash record (type 2).
    Blake,
    /// File headers each with a version record (type 4) of number 1.
    Version,
    /// File headers each with a redirection record (type 5): a Unix
    /// symbolic link to `t`.
    Redirect,
}

fn archive(shape: Shape) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    block(&[1, 0, 0], &mut out);
    for at in 0..COUNT {
        let name = format!("{at:06}");
        let mut extra = Vec::new();
        let kind = match shape {
            Shape::Plain => 2,
            Shape::Service => 3,
            Shape::Blake => {
                let mut body = vec![0u8];
                body.extend_from_slice(&[at as u8; 32]);
                record(2, &body, &mut extra);
                2
            }
            Shape::Version => {
                record(4, &[0, 1], &mut extra);
                2
            }
            Shape::Redirect => {
                record(5, &[1, 0, 1, b't'], &mut extra);
                2
            }
        };
        let name = if matches!(shape, Shape::Service) {
            // Three bytes, as a CMT or an ACL name is, and none of them.
            format!("X{:02}", at % 100)
        } else {
            name
        };
        file_layout(kind, name.as_bytes(), &extra, &mut out);
    }
    block(&[5, 0, 0], &mut out);
    out
}

fn open(bytes: &[u8], limit: u64) -> rarkit::Result<Archive> {
    let mut opts = ReadOptions::default();
    opts.memory.max_member_table = limit;
    Archive::open(Arc::new(bytes.to_vec()) as Arc<dyn RangeSource>, &opts)
}

fn is_table(err: &rarkit::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::LimitExceeded {
            resource: Resource::MemberTable,
            ..
        }
    )
}

/// The smallest `max_member_table` that opens `bytes`; every refusal on
/// the way must be the member table's.
fn smallest(bytes: &[u8]) -> u64 {
    let (mut refused, mut opened) = (0u64, 1u64 << 30);
    open(bytes, opened).expect("opens under 1 GiB");
    while opened - refused > 1 {
        let mid = refused + (opened - refused) / 2;
        match open(bytes, mid) {
            Ok(_) => opened = mid,
            Err(err) => {
                assert!(is_table(&err), "at {mid}: {err}");
                refused = mid;
            }
        }
    }
    opened
}

/// The process-wide working-memory counter is shared by every test in
/// this binary, so the tests here take turns.
static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// 3.2.9 S1: a service header is not a member, but the walk keeps a record
/// of it, and that record is held to the budget. What an archive charges
/// once open (`rarkit::memory::current`) is its tables' capacity, which
/// grows geometrically, so it may be up to twice what was counted against
/// the limit, and no more.
#[test]
fn service_headers_count_against_the_member_table() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let bytes = archive(Shape::Service);
    let limit = smallest(&bytes);
    let before = rarkit::memory::current();
    let archive = open(&bytes, limit).expect("opens at its smallest limit");
    let charged = rarkit::memory::current() - before;
    assert!(
        charged <= 2 * limit,
        "{COUNT} service headers opened under a {limit} byte member table \
         and hold {charged} bytes"
    );
    drop(archive);
}

/// Each per-member table grows the budget the archive needs by at least
/// what it holds: 32 bytes a BLAKE2sp digest; for a version or a
/// redirection record at least the member index it is kept with.
#[test]
fn every_per_member_record_counts_against_the_member_table() {
    let _turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    let plain = smallest(&archive(Shape::Plain));
    for (shape, what, least) in [
        (Shape::Blake, "BLAKE2sp digest", 32u64),
        (Shape::Version, "version record", 8),
        (Shape::Redirect, "redirection record", 8),
    ] {
        let needed = smallest(&archive(shape));
        assert!(
            needed >= plain + least * COUNT as u64,
            "{COUNT} members with a {what} each open under {needed} bytes, \
             {COUNT} plain members under {plain}: the {what}s were not counted"
        );
    }
}
