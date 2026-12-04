//! Two things a rewrite keeps from its source that it used to lose.
//!
//! **The quick-open locator of the reference layout** (18 Nov sweep item
//! 14). Spec G 3.6.2: the reference layout's main header carries a
//! locator with a quick-open offset, zero when no member earns an entry
//! and no block is written; 3.15: an archive that came in that layout goes
//! out in it. A rewrite that left no member with an entry dropped the
//! locator, so `rarfast k` wrote 7 bytes fewer than `rar k`, and a source
//! whose locator held a zero (no block) was not taken for the reference
//! layout at all.
//!
//! **An old embedded archive comment the read did not decode** (18 Nov
//! sweep item 5). A RAR 1.5 to 2.x main header holds its comment itself;
//! the rewrite rebuilds it from what the read decoded, and under a small
//! `MemoryPolicy::max_comment` the read decodes nothing, so `edit::lock`
//! wrote the archive without its comment and returned Ok. Now it refuses.
//!
//! Width and memory: archives of a few KiB, rewritten on the calling
//! thread under the default policy, but for the one read under a
//! `max_comment` of 1.

use std::path::PathBuf;
use std::sync::Arc;

use rarkit::{
    edit, Archive, ErrorKind, FilterPolicy, HostOs, Layout, MemberSpec, MemoryPolicy, Payload,
    RangeSource, ReadOptions, Unsupported, WriteFormat, WriteMethod, WriteOptions, Writer,
};

fn open_with(archive: &[u8], options: &ReadOptions) -> Archive {
    let src: Arc<dyn RangeSource> = Arc::new(archive.to_vec());
    Archive::open(src, options).expect("open")
}

fn open(archive: &[u8]) -> Archive {
    open_with(archive, &ReadOptions::default())
}

fn archive(layout: Layout, members: &[(&[u8], usize)]) -> Vec<u8> {
    let mut writer = Writer::new(WriteOptions {
        format: WriteFormat::Rar5,
        method: WriteMethod::Stored,
        filters: FilterPolicy::Off,
        layout,
        order: rarkit::MemberOrder::AsAdded,
        host_os: HostOs::Unix,
        ..WriteOptions::default()
    })
    .expect("options");
    let data: Vec<Vec<u8>> = members
        .iter()
        .enumerate()
        .map(|(i, (_, len))| (0..*len).map(|j| (j * 31 + i * 7) as u8).collect())
        .collect();
    for ((name, _), data) in members.iter().zip(&data) {
        writer
            .add(MemberSpec {
                name,
                payload: Payload::Bytes(data),
                mtime: None,
                attributes: 0,
                host_os: HostOs::Unix,
                is_directory: false,
            })
            .expect("add");
    }
    let mut out = Vec::new();
    writer.finish_into(&mut out).expect("finish");
    out
}

fn vint(bytes: &[u8], at: &mut usize) -> u64 {
    let mut value = 0u64;
    let mut shift = 0;
    loop {
        let byte = bytes[*at];
        *at += 1;
        value |= u64::from(byte & 0x7F) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            return value;
        }
    }
}

/// The main header's locator (spec F 3.2.8) as `(flags, quick-open
/// offset)`, or `None` when it carries none.
fn locator(archive: &[u8]) -> Option<(u64, Option<u64>)> {
    let mut at = 8 + 4; // the signature, the header CRC32
    let _size = vint(archive, &mut at);
    assert_eq!(vint(archive, &mut at), 1, "the main header");
    let flags = vint(archive, &mut at);
    if flags & 0x0001 == 0 {
        return None;
    }
    let extra = vint(archive, &mut at) as usize;
    let _archive_flags = vint(archive, &mut at);
    let end = at + extra;
    while at < end {
        let size = vint(archive, &mut at) as usize;
        let next = at + size;
        if vint(archive, &mut at) == 1 {
            let flags = vint(archive, &mut at);
            let quick_open = (flags & 0x0001 != 0).then(|| vint(archive, &mut at));
            return Some((flags, quick_open));
        }
        at = next;
    }
    None
}

fn has_quick_open_block(archive: &[u8]) -> bool {
    open(archive).services().any(|svc| svc.header.name == b"QO")
}

/// A reference-layout archive whose one member that earned an entry is
/// removed: no block is left, and the locator stays with a zero offset.
#[test]
fn a_rewrite_with_no_entry_left_keeps_a_zero_quick_open_locator() {
    let source = archive(
        Layout::Reference { quick_open: true },
        &[(b"big.bin", 5_000), (b"small.txt", 12)],
    );
    assert!(has_quick_open_block(&source));
    let mut out = Vec::new();
    edit::remove(&open(&source), &[b"big.bin"], &mut out).expect("remove");
    assert!(!has_quick_open_block(&out));
    assert_eq!(locator(&out), Some((0x0001, Some(0))));
    assert_eq!(open(&out).members().count(), 1);
}

/// A reference-layout archive with no block to begin with (its locator
/// holds a zero): it is the reference layout all the same, and goes out
/// in it.
#[test]
fn a_zero_locator_marks_the_reference_layout() {
    let source = archive(
        Layout::Reference { quick_open: true },
        &[(b"small.txt", 12)],
    );
    assert!(!has_quick_open_block(&source));
    assert_eq!(locator(&source), Some((0x0001, Some(0))));
    let mut out = Vec::new();
    edit::lock(&open(&source), &mut out).expect("lock");
    assert!(open(&out).is_locked());
    assert_eq!(locator(&out), Some((0x0001, Some(0))));

    // A member that earns an entry, added under that layout, comes back
    // with its block after a lock as well.
    let source = archive(
        Layout::Reference { quick_open: true },
        &[(b"small.txt", 12), (b"big.bin", 5_000)],
    );
    let mut out = Vec::new();
    edit::lock(&open(&source), &mut out).expect("lock");
    assert!(has_quick_open_block(&out));
    assert!(matches!(locator(&out), Some((0x0001, Some(offset))) if offset > 0));
}

/// The control: the default layout carries no locator in, and none out.
#[test]
fn the_default_layout_gets_no_locator() {
    let source = archive(Layout::default(), &[(b"small.txt", 12)]);
    assert_eq!(locator(&source), None);
    let mut out = Vec::new();
    edit::lock(&open(&source), &mut out).expect("lock");
    assert_eq!(locator(&out), None);
}

fn legacy(name: &str) -> Vec<u8> {
    let dir = match std::env::var("RARKIT_LEGACY_FIXTURES") {
        Ok(dir) => PathBuf::from(dir),
        Err(_) => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/legacy/archives"),
    };
    let path = dir.join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// `d155_cmt.rar`: a RAR 1.5 archive whose main header holds its comment.
/// Read under a `max_comment` of 1 the comment is not decoded, and a lock
/// is refused rather than written without it; under the default it is
/// kept; and an edit that names the comment needs nothing decoded.
#[test]
fn an_embedded_comment_the_read_did_not_decode_is_not_dropped() {
    let source = legacy("d155_cmt.rar");
    let whole = open(&source);
    let comment = whole.comment().expect("the fixture's comment").to_vec();

    let mut capped = ReadOptions::default();
    capped.memory = MemoryPolicy {
        max_comment: 1,
        ..MemoryPolicy::default()
    };
    let capped = open_with(&source, &capped);
    assert_eq!(capped.comment(), None);

    let mut out = Vec::new();
    let refused = edit::lock(&capped, &mut out).expect_err("a lock that would drop the comment");
    assert!(
        matches!(
            refused.kind(),
            ErrorKind::Unsupported(Unsupported::WriteFeature(_))
        ),
        "{refused}"
    );
    assert!(out.is_empty(), "nothing is written");

    let mut out = Vec::new();
    edit::lock(&whole, &mut out).expect("lock");
    let locked = open(&out);
    assert!(locked.is_locked());
    assert_eq!(locked.comment(), Some(&comment[..]));

    // Named by the caller, replaced or removed: nothing to keep.
    let mut out = Vec::new();
    edit::set_comment(&capped, Some(b"new"), &mut out).expect("replace");
    assert_eq!(open(&out).comment(), Some(&b"new"[..]));
    let mut out = Vec::new();
    edit::set_comment(&capped, None, &mut out).expect("remove");
    assert_eq!(open(&out).comment(), None);
}
