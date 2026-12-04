//! An edit keeps what it was not asked to change (spec G 3.15): a RAR 4
//! family volume's main header flag 0x0010, which says the set is named
//! in the numbered form (`.part1.rar`) rather than the old one (`.rar`,
//! `.r00`).
//!
//! A rewrite of a RAR 4 volume always set the flag (sweep of 9 Nov 2026,
//! item E5), so an old-named set came back claiming the new names. The
//! rule pinned here: the output carries the source's flag, set or clear.
//!
//! Width and memory: a stored set of three small volumes, default
//! policy, the calling thread.

use std::sync::Arc;

use rarkit::{
    edit, Archive, FilterPolicy, HostOs, MemberSpec, Payload, RangeSource, Rar4Version,
    ReadOptions, WriteFormat, WriteMethod, WriteOptions, Writer,
};

/// The RAR 4 main header's flags: the two bytes at offset 3 of the block
/// right behind the 7-byte signature.
fn main_flags(volume: &[u8]) -> u16 {
    u16::from_le_bytes([volume[7 + 3], volume[7 + 4]])
}

/// The volume with its main header's flag 0x0010 cleared and its CRC16
/// (the low half of the CRC32 of the header from its type byte) redone.
fn old_named(volume: &[u8]) -> Vec<u8> {
    let mut out = volume.to_vec();
    let size = usize::from(u16::from_le_bytes([out[7 + 5], out[7 + 6]]));
    let flags = main_flags(&out) & !0x0010;
    out[7 + 3..7 + 5].copy_from_slice(&flags.to_le_bytes());
    let crc = rarkit::checksum::crc32(&out[7 + 2..7 + size]) as u16;
    out[7..7 + 2].copy_from_slice(&crc.to_le_bytes());
    out
}

fn volumes() -> Vec<Vec<u8>> {
    let mut writer = Writer::new(WriteOptions {
        format: WriteFormat::Rar4(Rar4Version::V40),
        method: WriteMethod::Stored,
        filters: FilterPolicy::Off,
        host_os: HostOs::Unix,
        volume_size: Some(8_192),
        ..WriteOptions::default()
    })
    .unwrap();
    let data = rarkit_testdata::scramble(0xe5_0001, 20_000);
    writer
        .add(MemberSpec {
            name: b"payload.bin",
            payload: Payload::Bytes(&data),
            mtime: None,
            attributes: 0o100644,
            host_os: HostOs::Unix,
            is_directory: false,
        })
        .unwrap();
    let mut out: Vec<Vec<u8>> = Vec::new();
    writer.finish_volumes(&mut out).unwrap();
    out
}

#[test]
fn a_rar4_volume_rewrite_keeps_the_sources_numbering_flag() {
    let set = volumes();
    assert!(set.len() >= 2, "a set of volumes");
    for (index, volume) in set.iter().enumerate() {
        assert_ne!(main_flags(volume) & 0x0001, 0, "a volume");
        for source in [volume.clone(), old_named(volume)] {
            let src = Archive::open(
                Arc::new(source.clone()) as Arc<dyn RangeSource>,
                &ReadOptions::default(),
            )
            .unwrap_or_else(|e| panic!("volume {index}: {e}"));
            let mut out = Vec::new();
            edit::lock(&src, &mut out).unwrap();
            assert_eq!(
                main_flags(&out) & 0x0010,
                main_flags(&source) & 0x0010,
                "volume {index}: the numbering flag, source flags {:#06x}",
                main_flags(&source)
            );
            assert_ne!(main_flags(&out) & 0x0004, 0, "volume {index}: locked");
        }
    }
}
