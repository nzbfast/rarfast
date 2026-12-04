//! A RAR 3.x `RR` record that the block chain does not reach (19 Nov
//! sweep, REC-1).
//!
//! Spec L 3.7: damage in the archive's first sector, in the main header
//! just after the signature, is rebuilt, the reference reporting the
//! record not found and then finding it "by searching"
//! (`first-sector-after-signature`). rarkit found a RAR 3.x record only by
//! walking the chain from the signature, so one damaged bit in the
//! signature, the main header or a member header, or a first sector
//! zeroed, made `repair_inline` answer `NoRecord` where `rar r` 7.23
//! mends the archive byte for byte. The walk also took a header's
//! checksum over its whole length, where a header embedding an old
//! comment is checked only up to the comment (spec F 3.3.1 F3), and took
//! a file header's data length from flag 0x8000 (spec F 3.3.2 G1 says
//! the packed size is the length whatever the flag).
//!
//! Threads and memory: archives of 20 KiB to 70 KiB, repaired under a
//! policy of at most 4 workers and a 16 MiB repair limit.

use std::path::PathBuf;

use rarkit::memory::MemoryPolicy;
use rarkit::recovery::{repair_inline, scan_inline};
use rarkit::{
    FilterPolicy, HostOs, MemberSpec, Payload, ReadOptions, WriteFormat, WriteOptions, Writer,
};

const SECTOR: usize = 512;

fn options() -> ReadOptions {
    ReadOptions::default().with_memory(MemoryPolicy {
        repair_limit: 16 << 20,
        max_workers: 4,
        ..MemoryPolicy::from_limit(64 << 20)
    })
}

fn noise(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect()
}

fn crc32(bytes: &[u8]) -> u32 {
    crc32fast::hash(bytes)
}

fn legacy(name: &str) -> Vec<u8> {
    let dir = match std::env::var("RARKIT_LEGACY_FIXTURES") {
        Ok(dir) => PathBuf::from(dir),
        Err(_) => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/legacy/archives"),
    };
    let path = dir.join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// rarkit's own RAR 4 writer at `-rr10`, two stored members.
fn written(recovery: Option<u32>) -> Vec<u8> {
    let mut writer = Writer::new(WriteOptions {
        format: WriteFormat::Rar4(rarkit::Rar4Version::V40),
        method: rarkit::WriteMethod::Stored,
        filters: FilterPolicy::Off,
        host_os: HostOs::Unix,
        recovery_percent: recovery,
        workers: Some(1),
        ..WriteOptions::default()
    })
    .unwrap();
    let one = noise(9_000, 7);
    let two = noise(11_000, 11);
    for (name, data) in [(&b"one.bin"[..], &one), (b"two.bin", &two)] {
        writer
            .add(MemberSpec {
                name,
                payload: Payload::Bytes(data),
                mtime: None,
                attributes: 0o100644,
                host_os: HostOs::Unix,
                is_directory: false,
            })
            .unwrap();
    }
    let mut out = Vec::new();
    writer.finish_into(&mut out).unwrap();
    out
}

fn repaired(damaged: &[u8]) -> rarkit::Result<Vec<u8>> {
    let mut out = Vec::new();
    repair_inline(&damaged.to_vec(), &options(), &mut out)?;
    Ok(out)
}

/// One arm's damage, named.
type Damage = (&'static str, Box<dyn Fn(&mut Vec<u8>)>);

/// The damage of the sweep's arms, each inside the first sector.
fn damages() -> Vec<Damage> {
    vec![
        (
            "signature bit at 0",
            Box::new(|a: &mut Vec<u8>| a[0] ^= 0x01),
        ),
        (
            "main header bit at 10",
            Box::new(|a: &mut Vec<u8>| a[10] ^= 0x01),
        ),
        (
            "member header bit at 25",
            Box::new(|a: &mut Vec<u8>| a[25] ^= 0x01),
        ),
        (
            "first 64 bytes zeroed",
            Box::new(|a: &mut Vec<u8>| a[..64].fill(0)),
        ),
    ]
}

fn mended_every_way(name: &str, archive: &[u8]) {
    for (what, damage) in damages() {
        let mut damaged = archive.to_vec();
        damage(&mut damaged);
        assert_ne!(damaged, archive);
        let chunks = scan_inline(&damaged.to_vec())
            .unwrap_or_else(|e| panic!("{name}, {what}: scan_inline: {e}"));
        assert_eq!(chunks.len(), 1, "{name}, {what}");
        let out = repaired(&damaged).unwrap_or_else(|e| panic!("{name}, {what}: repair: {e}"));
        assert!(out == archive, "{name}, {what}: not mended byte for byte");
    }
}

#[test]
fn a_damaged_head_is_mended_on_rarkits_own_record() {
    mended_every_way("rarkit V40 -rr10", &written(Some(10)));
}

#[test]
fn a_damaged_head_is_mended_on_genuine_records() {
    for name in ["r420_rr.rar", "r393_rr.rar"] {
        mended_every_way(name, &legacy(name));
    }
}

/// The record's header itself damaged, its own checksum then failing: no
/// search takes it (spec L 3.7, `header-crc-wrong`).
#[test]
fn a_record_whose_own_header_fails_is_not_taken_by_the_search() {
    let mut archive = written(Some(10));
    let mark = archive
        .windows(8)
        .rposition(|w| w == b"Protect+")
        .expect("the mark");
    // A bit of `r`, inside the checked span, and the first sector too.
    archive[mark + 8] ^= 0x40;
    archive[10] ^= 0x01;
    let err = repaired(&archive).expect_err("no record");
    assert!(
        matches!(
            err.kind(),
            rarkit::ErrorKind::Recovery(rarkit::RecoveryFailure::NoRecord)
        ),
        "{err}"
    );
}

/// The `RR` subblock's header of `archive`, and where it begins.
fn record_header(archive: &[u8]) -> (usize, Vec<u8>) {
    let mark = archive
        .windows(8)
        .rposition(|w| w == b"Protect+")
        .expect("the mark");
    let at = mark - 34;
    let size = usize::from(u16::from_le_bytes([archive[at + 5], archive[at + 6]]));
    (at, archive[at..at + size].to_vec())
}

/// A record over `protected` at `r` parity sectors, its header from
/// `template` (spec L 3.7: the tags, then the XOR of each class).
fn record_over(protected: &[u8], r: usize, template: &[u8]) -> Vec<u8> {
    let n = protected.len().div_ceil(SECTOR);
    let mut area = Vec::new();
    let mut parity = vec![0u8; SECTOR * r];
    for s in 0..n {
        let mut sector = [0u8; SECTOR];
        let end = ((s + 1) * SECTOR).min(protected.len());
        sector[..end - s * SECTOR].copy_from_slice(&protected[s * SECTOR..end]);
        area.extend_from_slice(&(!crc32(&sector) as u16).to_le_bytes());
        let class = (s % r) * SECTOR;
        for (to, from) in parity[class..class + SECTOR].iter_mut().zip(&sector) {
            *to ^= from;
        }
    }
    area.extend(parity);
    let mut header = template.to_vec();
    header[7..11].copy_from_slice(&(area.len() as u32).to_le_bytes());
    header[11..15].copy_from_slice(&(area.len() as u32).to_le_bytes());
    header[16..20].copy_from_slice(&crc32(&area).to_le_bytes());
    header[42..46].copy_from_slice(&(r as u32).to_le_bytes());
    header[46..50].copy_from_slice(&(n as u32).to_le_bytes());
    let crc = crc32(&header[2..]) as u16;
    header[..2].copy_from_slice(&crc.to_le_bytes());
    header.extend(area);
    header
}

/// A RAR 4 archive whose main header embeds an old comment block (flag
/// 0x0002, spec F 3.3.4), its checksum over offsets 2 to 12 only (F3),
/// and an `RR` record over all of it: payload damage, every header whole,
/// is mended. The walk took the main header's checksum over its whole
/// length and stopped there.
#[test]
fn a_main_header_embedding_a_comment_does_not_stop_the_walk() {
    let plain = written(None);
    let (_, template) = record_header(&written(Some(10)));
    // signature 7, main header 13, then the blocks; the end block last.
    let end_at = plain.len() - 7;
    assert_eq!(plain[end_at + 2], 0x7B, "the end block");
    let text = b"hello";
    let mut comment = vec![0, 0, 0x75, 0, 0];
    comment.extend_from_slice(&((13 + text.len()) as u16).to_le_bytes());
    comment.extend_from_slice(&(text.len() as u16).to_le_bytes());
    comment.push(15);
    comment.push(0x30);
    comment.extend_from_slice(&(crc32(text) as u16).to_le_bytes());
    let c = crc32(&comment[2..13]) as u16;
    comment[..2].copy_from_slice(&c.to_le_bytes());
    comment.extend_from_slice(text);
    let mut main = plain[7..20].to_vec();
    let flags = u16::from_le_bytes([main[3], main[4]]) | 0x0002 | 0x0040;
    main[3..5].copy_from_slice(&flags.to_le_bytes());
    main[5..7].copy_from_slice(&((13 + comment.len()) as u16).to_le_bytes());
    let c = crc32(&main[2..13]) as u16;
    main[..2].copy_from_slice(&c.to_le_bytes());
    main.extend(comment);

    let mut protected = plain[..7].to_vec();
    protected.extend(main);
    protected.extend_from_slice(&plain[20..end_at]);
    let mut archive = protected.clone();
    archive.extend(record_over(&protected, 2, &template));
    archive.extend_from_slice(&plain[end_at..]);

    let opened = rarkit::Archive::open(
        std::sync::Arc::new(archive.clone()),
        &ReadOptions::default(),
    )
    .expect("the constructed archive reads");
    assert_eq!(opened.comment(), Some(&text[..]));

    let mut damaged = archive.clone();
    damaged[600] ^= 0x10;
    let out = repaired(&damaged).expect("repair");
    assert!(out == archive, "not mended byte for byte");
}

/// Member headers with flag 0x8000 clear, which spec F 3.3.2 G1 reads
/// as usual: the walk steps over their data by the packed size and
/// reaches the record, and payload damage is mended.
#[test]
fn member_headers_without_the_data_flag_do_not_stop_the_walk() {
    let plain = written(None);
    let (_, template) = record_header(&written(Some(10)));
    let end_at = plain.len() - 7;
    let mut protected = plain[..end_at].to_vec();
    let mut at = 20;
    while at < end_at {
        let kind = protected[at + 2];
        let size = usize::from(u16::from_le_bytes([protected[at + 5], protected[at + 6]]));
        let data = u32::from_le_bytes(protected[at + 7..at + 11].try_into().unwrap()) as usize;
        assert_eq!(kind, 0x74);
        let flags = u16::from_le_bytes([protected[at + 3], protected[at + 4]]) & !0x8000;
        protected[at + 3..at + 5].copy_from_slice(&flags.to_le_bytes());
        let c = crc32(&protected[at + 2..at + size]) as u16;
        protected[at..at + 2].copy_from_slice(&c.to_le_bytes());
        at += size + data;
    }
    let mut archive = protected.clone();
    archive.extend(record_over(&protected, 2, &template));
    archive.extend_from_slice(&plain[end_at..]);

    let mut damaged = archive.clone();
    damaged[9_500] ^= 0x10;
    let out = repaired(&damaged).expect("repair");
    assert!(out == archive, "not mended byte for byte");
}
