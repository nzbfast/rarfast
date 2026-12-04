//! Spec F 3.3.9, its last paragraph: in the RAR 1.5 to 4.x container a
//! reader "reports one comment, the first met", and 3.3.9 returns its
//! bytes only when "the comment's own check passes". A `CMT` service block
//! (3.3.3 B3) has a file header's layout, so its own check is the CRC32
//! field of that layout, over the comment text; and, as 3.2.9 S3 and
//! 3.3.3 B3 say of the comment, it is the block placed BEFORE the members.
//!
//! Each archive is built here by hand: a main header, stored `CMT` blocks
//! (method 0x30, unpack version 29) and one stored member, in the shapes
//! below. Reference unrar 7.23 for macOS, asked on the same five shapes
//! (9 Nov 2026): `cmt-first` and `cmt-two` print "first comment" and test
//! OK; `cmt-after` prints no comment and tests OK; `cmt-badcrc` and
//! `cmt-badcrc-then-good` print "The archive comment is corrupt", no
//! text, and test the member OK with exit 3.

use std::sync::Arc;

use rarkit::{Archive, RangeSource, ReadOptions};

fn stamp(mut header: Vec<u8>) -> Vec<u8> {
    let size = header.len() as u16;
    header[5..7].copy_from_slice(&size.to_le_bytes());
    let check = crc32fast::hash(&header[2..]) as u16;
    header[..2].copy_from_slice(&check.to_le_bytes());
    header
}

/// A stored block of the file header layout (spec F 3.3.5).
fn stored(kind: u8, name: &[u8], data: &[u8], crc: u32) -> Vec<u8> {
    let mut header = vec![0, 0, kind];
    header.extend_from_slice(&0x8000u16.to_le_bytes());
    header.extend_from_slice(&[0, 0]);
    header.extend_from_slice(&(data.len() as u32).to_le_bytes());
    header.extend_from_slice(&(data.len() as u32).to_le_bytes());
    header.push(2);
    header.extend_from_slice(&crc.to_le_bytes());
    header.extend_from_slice(&0x5A21_0000u32.to_le_bytes());
    header.push(29);
    header.push(0x30);
    header.extend_from_slice(&(name.len() as u16).to_le_bytes());
    header.extend_from_slice(&0x20u32.to_le_bytes());
    header.extend_from_slice(name);
    let mut out = stamp(header);
    out.extend_from_slice(data);
    out
}

const FIRST: &[u8] = b"first comment";
const SECOND: &[u8] = b"second comment";

fn cmt(text: &[u8]) -> Vec<u8> {
    stored(0x7A, b"CMT", text, crc32fast::hash(text))
}

fn cmt_bad(text: &[u8]) -> Vec<u8> {
    stored(0x7A, b"CMT", text, crc32fast::hash(text) ^ 1)
}

fn member() -> Vec<u8> {
    stored(0x74, b"a.txt", b"hello\n", crc32fast::hash(b"hello\n"))
}

fn archive(blocks: &[Vec<u8>]) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x00".to_vec();
    let mut main = vec![0, 0, 0x73, 0, 0, 0, 0];
    main.extend_from_slice(&[0; 6]);
    out.extend_from_slice(&stamp(main));
    for block in blocks {
        out.extend_from_slice(block);
    }
    out.extend_from_slice(&stamp(vec![0, 0, 0x7B, 0x00, 0x40, 0, 0]));
    out
}

fn comment(blocks: &[Vec<u8>]) -> Option<Vec<u8>> {
    let archive = Archive::open(
        Arc::new(archive(blocks)) as Arc<dyn RangeSource>,
        &ReadOptions::default(),
    )
    .expect("a comment never fails the open");
    assert_eq!(archive.members().count(), 1);
    archive.comment().map(<[u8]>::to_vec)
}

/// The control: one sound `CMT` before the member is the comment.
#[test]
fn one_cmt_before_the_members_is_the_comment() {
    assert_eq!(comment(&[cmt(FIRST), member()]).as_deref(), Some(FIRST));
}

/// Of two, the FIRST met.
#[test]
fn of_two_cmt_blocks_the_first_is_the_comment() {
    assert_eq!(
        comment(&[cmt(FIRST), cmt(SECOND), member()]).as_deref(),
        Some(FIRST)
    );
}

/// One after the members is not the comment.
#[test]
fn a_cmt_after_the_members_is_no_comment() {
    assert_eq!(comment(&[member(), cmt(SECOND)]), None);
}

/// One whose CRC32 does not match its text is no comment.
#[test]
fn a_cmt_failing_its_checksum_is_no_comment() {
    assert_eq!(comment(&[cmt_bad(FIRST), member()]), None);
}

/// And a sound one after it does not take its place: the first met is the
/// comment, and it failed.
#[test]
fn a_sound_cmt_after_a_failed_one_is_not_the_comment() {
    assert_eq!(comment(&[cmt_bad(FIRST), cmt(SECOND), member()]), None);
}
