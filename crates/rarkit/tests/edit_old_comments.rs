//! A rewrite and the comments of the RAR 1.5 to 4 family: the old comment
//! block embedded in a file header (spec F 3.3.9, its checksum span 3.3.1
//! F3), and a `CMT` service block standing where it is not the archive
//! comment (spec F 3.3.3 B3: the first met before any member is).
//!
//! Every archive here is built by hand to the specification, with every
//! checksum right. Where the reference `unrar` is installed, the renamed
//! archive is also tested with it.
//!
//! Width and memory: the archives are under 1 KiB, a rewrite copies bytes
//! on the calling thread, every read uses the default memory policy.

use std::sync::Arc;

use rarkit::{edit, Archive, RangeSource, ReadOptions};

const MARK4: &[u8] = b"Rar!\x1a\x07\x00";

fn crc16(bytes: &[u8]) -> u16 {
    crc32fast::hash(bytes) as u16
}

/// A RAR 2.0 main header of 13 bytes, its flags as given.
fn main20(flags: u16) -> Vec<u8> {
    let mut h = vec![0, 0, 0x73];
    h.extend_from_slice(&flags.to_le_bytes());
    h.extend_from_slice(&13u16.to_le_bytes());
    h.extend_from_slice(&[0; 6]);
    let c = crc16(&h[2..]);
    h[..2].copy_from_slice(&c.to_le_bytes());
    h
}

/// An old comment block (spec F 3.3.9) holding `text` stored: its own
/// checksum over its offsets 2 to 12 (3.3.1 F3), the comment's CRC16 the
/// low half of the CRC-32 of the text.
fn comment_block(text: &[u8]) -> Vec<u8> {
    let mut b = vec![0, 0, 0x75, 0, 0];
    b.extend_from_slice(&((13 + text.len()) as u16).to_le_bytes());
    b.extend_from_slice(&(text.len() as u16).to_le_bytes());
    b.push(15);
    b.push(0x30);
    b.extend_from_slice(&crc16(text).to_le_bytes());
    let c = crc16(&b[2..13]);
    b[..2].copy_from_slice(&c.to_le_bytes());
    b.extend_from_slice(text);
    b
}

/// A RAR 2.0 stored file header of `name` holding `data`, embedding a
/// comment block of `comment` when given (file flag 0x0008), with its
/// checksum over offset 2 up to the end of the name (3.3.1 F3).
fn file20(name: &[u8], data: &[u8], comment: Option<&[u8]>) -> Vec<u8> {
    let flags: u16 = 0x8000 | if comment.is_some() { 0x0008 } else { 0 };
    let mut h = vec![0, 0, 0x74];
    h.extend_from_slice(&flags.to_le_bytes());
    h.extend_from_slice(&[0, 0]);
    h.extend_from_slice(&(data.len() as u32).to_le_bytes());
    h.extend_from_slice(&(data.len() as u32).to_le_bytes());
    h.push(0); // MS-DOS
    h.extend_from_slice(&crc32fast::hash(data).to_le_bytes());
    h.extend_from_slice(&0x5A21_0000u32.to_le_bytes());
    h.push(20);
    h.push(0x30);
    h.extend_from_slice(&(name.len() as u16).to_le_bytes());
    h.extend_from_slice(&0x20u32.to_le_bytes());
    h.extend_from_slice(name);
    let name_end = h.len();
    if let Some(text) = comment {
        h.extend_from_slice(&comment_block(text));
    }
    let size = h.len() as u16;
    h[5..7].copy_from_slice(&size.to_le_bytes());
    let c = crc16(&h[2..name_end]);
    h[..2].copy_from_slice(&c.to_le_bytes());
    h.extend_from_slice(data);
    h
}

fn open(bytes: &[u8]) -> rarkit::Result<Archive> {
    let src: Arc<dyn RangeSource> = Arc::new(bytes.to_vec());
    Archive::open(src, &ReadOptions::default())
}

fn names(archive: &Archive) -> Vec<Vec<u8>> {
    archive.members().map(|m| m.name.to_vec()).collect()
}

/// What the reference `unrar t` prints and answers for `bytes`, or `None`
/// where it is not installed.
fn unrar_t(bytes: &[u8], tag: &str) -> Option<(Option<i32>, String)> {
    let dir =
        std::env::temp_dir().join(format!("rarkit-old-comments-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).ok()?;
    let path = dir.join("a.rar");
    std::fs::write(&path, bytes).ok()?;
    let out = std::process::Command::new("unrar")
        .arg("t")
        .arg("-idc")
        .arg(&path)
        .output()
        .ok();
    let _ = std::fs::remove_dir_all(&dir);
    let out = out?;
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    Some((out.status.code(), text))
}

/// Spec F 3.3.1 F3: a file header that embeds an old comment block is
/// checksummed up to the end of its name. A rename moves the name and
/// keeps the block, so the checksum it writes is over the same span, and
/// the renamed archive opens as the source did.
#[test]
fn a_rename_keeps_an_embedded_file_comment_outside_the_header_checksum() {
    let mut bytes = MARK4.to_vec();
    bytes.extend_from_slice(&main20(0));
    bytes.extend_from_slice(&file20(b"A.TXT", b"first member", Some(b"a comment")));
    bytes.extend_from_slice(&file20(b"B.TXT", b"second", None));
    let source = open(&bytes).expect("the built archive opens");
    assert_eq!(names(&source), [b"A.TXT".to_vec(), b"B.TXT".to_vec()]);

    let mut renamed = Vec::new();
    edit::rename(&source, b"A.TXT", b"LONGER.TXT", &mut renamed).expect("rename");
    let back = open(&renamed).unwrap_or_else(|e| panic!("the renamed archive: {e}"));
    assert_eq!(names(&back), [b"LONGER.TXT".to_vec(), b"B.TXT".to_vec()]);

    // The reference reads the renamed archive as it reads the source: no
    // header it calls corrupt, and the same answer.
    if let (Some(before), Some(after)) = (unrar_t(&bytes, "src"), unrar_t(&renamed, "out")) {
        assert!(
            !after.1.contains("corrupt"),
            "unrar t on the renamed archive: {}",
            after.1
        );
        assert_eq!(before.0, after.0, "{}\n----\n{}", before.1, after.1);
    }
}

/// A RAR 3 style `CMT` service block (spec F 3.3.3 B3) holding `text`
/// stored, in the file header layout, its CRC-32 field over the text.
fn cmt_block(text: &[u8]) -> Vec<u8> {
    let name = b"CMT";
    let mut h = vec![0, 0, 0x7A];
    h.extend_from_slice(&0x8000u16.to_le_bytes());
    h.extend_from_slice(&[0, 0]);
    h.extend_from_slice(&(text.len() as u32).to_le_bytes());
    h.extend_from_slice(&(text.len() as u32).to_le_bytes());
    h.push(2);
    h.extend_from_slice(&crc32fast::hash(text).to_le_bytes());
    h.extend_from_slice(&0u32.to_le_bytes());
    h.push(29);
    h.push(0x30);
    h.extend_from_slice(&(name.len() as u16).to_le_bytes());
    h.extend_from_slice(&0u32.to_le_bytes());
    h.extend_from_slice(name);
    let size = h.len() as u16;
    h[5..7].copy_from_slice(&size.to_le_bytes());
    let c = crc16(&h[2..]);
    h[..2].copy_from_slice(&c.to_le_bytes());
    h.extend_from_slice(text);
    h
}

fn locked(bytes: &[u8]) -> Archive {
    let mut out = Vec::new();
    edit::lock(&open(bytes).expect("source"), &mut out).expect("lock");
    open(&out).unwrap_or_else(|e| panic!("the locked archive: {e}"))
}

/// A `CMT` block after the members is not the archive comment (the
/// reader's rule, spec F 3.3.3 B3 and 3.3.9: the first met before any
/// member), and an edit that does not touch the comment does not move it
/// to where the comment lives and make it one (spec G 3.15).
#[test]
fn a_rar4_cmt_block_after_the_members_stays_no_comment_through_an_edit() {
    let mut bytes = MARK4.to_vec();
    bytes.extend_from_slice(&main20(0));
    bytes.extend_from_slice(&file20(b"A.TXT", b"member", None));
    bytes.extend_from_slice(&cmt_block(b"ghost"));
    let source = open(&bytes).expect("the built archive opens");
    assert_eq!(source.comment(), None, "a trailing CMT is no comment");
    let back = locked(&bytes);
    assert_eq!(
        back.comment(),
        None,
        "the edit made the trailing CMT the comment"
    );
    assert_eq!(names(&back), [b"A.TXT".to_vec()]);
}

/// Of two `CMT` blocks before the members the first is the comment, and
/// stays the comment through an edit.
#[test]
fn of_two_rar4_cmt_blocks_the_first_stays_the_comment_through_an_edit() {
    let mut bytes = MARK4.to_vec();
    bytes.extend_from_slice(&main20(0));
    bytes.extend_from_slice(&cmt_block(b"first"));
    bytes.extend_from_slice(&cmt_block(b"second"));
    bytes.extend_from_slice(&file20(b"A.TXT", b"member", None));
    assert_eq!(open(&bytes).unwrap().comment(), Some(&b"first"[..]));
    assert_eq!(locked(&bytes).comment(), Some(&b"first"[..]));
}

/// A RAR 1.5 to 2.x main header that embeds the archive comment (flag
/// 0x0002, spec F 3.3.9): an edit keeps it, `set_comment(None)` removes
/// it, and `set_comment(Some)` replaces it. A `CMT` block after the
/// members stays no comment beside it.
#[test]
fn a_main_header_comment_is_kept_cleared_and_replaced_by_an_edit() {
    let text = b"old comment";
    let mut main = vec![0, 0, 0x73];
    main.extend_from_slice(&0x0002u16.to_le_bytes());
    main.extend_from_slice(&[0, 0]);
    main.extend_from_slice(&[0; 6]);
    main.extend_from_slice(&comment_block(text));
    let size = main.len() as u16;
    main[5..7].copy_from_slice(&size.to_le_bytes());
    let c = crc16(&main[2..13]);
    main[..2].copy_from_slice(&c.to_le_bytes());
    let mut bytes = MARK4.to_vec();
    bytes.extend_from_slice(&main);
    bytes.extend_from_slice(&file20(b"A.TXT", b"member", None));
    bytes.extend_from_slice(&cmt_block(b"ghost"));
    let source = open(&bytes).expect("the built archive opens");
    assert_eq!(source.comment(), Some(&text[..]));

    assert_eq!(locked(&bytes).comment(), Some(&text[..]));
    let mut out = Vec::new();
    edit::set_comment(&source, None, &mut out).expect("clear");
    assert_eq!(open(&out).expect("cleared").comment(), None);
    let mut out = Vec::new();
    edit::set_comment(&source, Some(b"new"), &mut out).expect("replace");
    assert_eq!(open(&out).expect("replaced").comment(), Some(&b"new"[..]));
}
