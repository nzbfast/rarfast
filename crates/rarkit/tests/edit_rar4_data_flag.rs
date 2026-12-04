//! A RAR 4 family rename of a member whose header has flag 0x8000 clear.
//!
//! Spec F 3.3.2 G1: a file header (type 0x74) and a service header (type
//! 0x7A) carry the packed size at offset 7 whether or not flag 0x8000 is
//! set, and it is the data length either way. The rename splice took the
//! flag for the field's presence, read the name length and the name 4
//! bytes early, and re-sealed what it made under a fresh CRC16: the
//! renamed member came back with a cut name, a different time and forged
//! attributes, from a call that returned Ok. With a time in the header it
//! refused a valid archive instead.
//!
//! Width and memory: archives of a few hundred bytes, rewritten on the
//! calling thread under the default policy.

use std::sync::Arc;

use rarkit::{
    edit, Archive, BlockKind, FilterPolicy, HostOs, MemberSpec, Payload, RangeSource, Rar4Version,
    ReadOptions, Timestamp, WriteFormat, WriteMethod, WriteOptions, Writer,
};

fn open(archive: &[u8]) -> Archive {
    let src: Arc<dyn RangeSource> = Arc::new(archive.to_vec());
    Archive::open(src, &ReadOptions::default()).expect("open")
}

/// A stored RAR 4 archive of a 12 byte file, an empty file and a
/// directory, each with `mtime`.
fn archive(mtime: Option<Timestamp>) -> Vec<u8> {
    let options = WriteOptions {
        format: WriteFormat::Rar4(Rar4Version::V40),
        method: WriteMethod::Stored,
        host_os: HostOs::Unix,
        filters: FilterPolicy::Off,
        ..WriteOptions::default()
    };
    let mut writer = Writer::new(options).expect("options");
    for (name, data, is_directory, attributes) in [
        (&b"file12.txt"[..], &b"hello_world!"[..], false, 0o100644),
        (&b"empty.txt"[..], &b""[..], false, 0o100600),
        (&b"some_dir"[..], &b""[..], true, 0o040755),
    ] {
        writer
            .add(MemberSpec {
                name,
                payload: Payload::Bytes(data),
                mtime,
                attributes,
                host_os: HostOs::Unix,
                is_directory,
            })
            .expect("add");
    }
    let mut out = Vec::new();
    writer.finish_into(&mut out).expect("finish");
    out
}

/// The CRC16 of a RAR 4 family header: the low half of the CRC32 of its
/// bytes from offset 2 (spec F 3.3.1).
fn crc16(bytes: &[u8]) -> u16 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc as u16
}

/// `archive` with flag 0x8000 cleared on every file header and each
/// header re-sealed: still a valid archive by G1.
fn without_data_flag(mut archive: Vec<u8>) -> Vec<u8> {
    let starts: Vec<usize> = open(&archive)
        .blocks()
        .filter(|block| block.kind == BlockKind::File)
        .map(|block| block.range.start as usize)
        .collect();
    assert_eq!(starts.len(), 3);
    for at in starts {
        let flags = u16::from_le_bytes([archive[at + 3], archive[at + 4]]);
        assert_ne!(flags & 0x8000, 0, "the Writer sets 0x8000");
        archive[at + 3..at + 5].copy_from_slice(&(flags & !0x8000).to_le_bytes());
        let size = usize::from(u16::from_le_bytes([archive[at + 5], archive[at + 6]]));
        let crc = crc16(&archive[at + 2..at + size]);
        archive[at..at + 2].copy_from_slice(&crc.to_le_bytes());
    }
    archive
}

type Seen = (Vec<u8>, Option<u64>, u64, Option<Timestamp>, u32, bool);

fn members(archive: &Archive) -> Vec<Seen> {
    archive
        .members()
        .map(|m| {
            (
                m.name.to_vec(),
                m.unpacked_size,
                m.packed_size,
                m.mtime,
                m.attributes,
                m.is_directory,
            )
        })
        .collect()
}

fn rename_each(mtime: Option<Timestamp>) {
    let input = without_data_flag(archive(mtime));
    let source = open(&input);
    let before = members(&source);
    for (from, to) in [
        (&b"file12.txt"[..], &b"renamed_file.txt"[..]),
        (&b"empty.txt"[..], &b"empty_name"[..]),
        (&b"some_dir"[..], &b"other_dir"[..]),
    ] {
        let mut out = Vec::new();
        let report = edit::rename(&source, from, to, &mut out)
            .unwrap_or_else(|e| panic!("renaming {from:?} with mtime {mtime:?}: {e}"));
        assert_eq!(report.renamed, vec![from.to_vec()]);
        let after = members(&open(&out));
        let mut want = before.clone();
        for member in &mut want {
            if member.0 == from {
                member.0 = to.to_vec();
            }
        }
        assert_eq!(after, want, "only the name changes (mtime {mtime:?})");
        // The flag is kept as the input had it.
        let renamed = open(&out);
        let block = renamed
            .blocks()
            .filter(|b| b.kind == BlockKind::File)
            .nth(before.iter().position(|m| m.0 == from).expect("member"))
            .expect("block");
        let at = block.range.start as usize;
        assert_eq!(u16::from_le_bytes([out[at + 3], out[at + 4]]) & 0x8000, 0);
    }
}

#[test]
fn rename_without_the_data_flag_and_without_a_time() {
    rename_each(None);
}

#[test]
fn rename_without_the_data_flag_with_a_time() {
    rename_each(Some(Timestamp {
        unix_seconds: 1_700_000_000,
        nanos: 0,
    }));
}
