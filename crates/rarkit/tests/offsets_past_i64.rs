//! Offsets near the top of a u64: a header walk whose positions sum past
//! it, and a file read past the largest offset the system call takes.
//!
//! Width and memory: every read here is `Archive::open`, on the calling thread alone, holding a few hundred bytes.

use std::sync::Arc;

use rarkit::{Archive, ErrorKind, RangeSource, ReadOptions};

fn vint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// A RAR 5 block of these fields: its size and its CRC-32 in front.
fn block5(fields: &[u8]) -> Vec<u8> {
    let mut sized = Vec::new();
    vint(&mut sized, fields.len() as u64);
    sized.extend_from_slice(fields);
    let mut out = crc32fast::hash(&sized).to_le_bytes().to_vec();
    out.extend_from_slice(&sized);
    out
}

/// A RAR 5 stored file header whose data area is DECLARED `declared`.
fn file5(name: &[u8], declared: u64) -> Vec<u8> {
    let mut file = Vec::new();
    vint(&mut file, 2); // FILE
    vint(&mut file, 2); // a data area follows
    vint(&mut file, declared);
    vint(&mut file, 0x04); // CRC32 present
    vint(&mut file, 0); // unpacked size
    vint(&mut file, 0); // attributes
    file.extend_from_slice(&0u32.to_le_bytes());
    vint(&mut file, 0); // stored
    vint(&mut file, 1); // host OS: Unix
    vint(&mut file, name.len() as u64);
    file.extend_from_slice(name);
    block5(&file)
}

/// Signature, main header and one file header declaring the largest data
/// area a vint holds: the next header would stand past `i64::MAX`.
fn one_huge_member() -> Vec<u8> {
    let mut bytes = b"Rar!\x1a\x07\x01\x00".to_vec();
    bytes.extend_from_slice(&block5(&[1, 0, 0]));
    bytes.extend_from_slice(&file5(b"outer", i64::MAX as u64));
    bytes
}

/// A file read at an offset past `i64::MAX` is past the end of the file:
/// `Ok(0)` (spec API 3.1), not the system's refusal of a negative offset.
#[test]
fn a_file_read_past_i64_max_is_the_end_of_the_file() {
    let path = std::env::temp_dir().join(format!("rarkit-past-i64-{}.bin", std::process::id()));
    std::fs::write(&path, b"forty bytes or so").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let mut buf = [0u8; 16];
    for offset in [i64::MAX as u64, i64::MAX as u64 + 1, u64::MAX - 3, u64::MAX] {
        let got = RangeSource::read_at(&file, offset, &mut buf);
        assert_eq!(got.ok(), Some(0), "offset {offset:#x}");
    }
    // Where the read itself would carry past the top, the bytes below it
    // are still answered.
    assert_eq!(RangeSource::read_at(&file, 0, &mut buf).ok(), Some(16));
    let _ = std::fs::remove_file(&path);
}

/// The archive on a real file: its data area runs past `i64::MAX`, so the
/// verdict is `Truncated`, as on the same bytes held in memory.
#[test]
fn a_data_area_past_i64_max_on_a_file_is_truncated() {
    let bytes = one_huge_member();
    let in_memory = Archive::open(
        Arc::new(bytes.clone()) as Arc<dyn RangeSource>,
        &ReadOptions::default(),
    )
    .expect_err("in memory: opened");
    assert!(
        matches!(in_memory.kind(), ErrorKind::Truncated),
        "{:?}",
        in_memory.kind()
    );

    let path = std::env::temp_dir().join(format!("rarkit-huge-member-{}.rar", std::process::id()));
    std::fs::write(&path, &bytes).unwrap();
    let on_file =
        Archive::open_path(&path, &ReadOptions::default()).expect_err("on a file: opened");
    let _ = std::fs::remove_file(&path);
    assert!(
        matches!(on_file.kind(), ErrorKind::Truncated),
        "{:?}",
        on_file.kind()
    );
}

/// A source that holds `head` at zero and `far` at `far_at`, and reads as
/// zeros everywhere else up to the top of a u64.
struct Sparse {
    head: Vec<u8>,
    far: Vec<u8>,
    far_at: u64,
}

impl RangeSource for Sparse {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min((u64::MAX - offset).min(1 << 20) as usize);
        let buf = &mut buf[..n];
        buf.fill(0);
        for (at, bytes) in [(0u64, &self.head), (self.far_at, &self.far)] {
            let end = at + bytes.len() as u64;
            if offset < end && offset + n as u64 > at {
                let from = offset.max(at);
                let to = end.min(offset + n as u64);
                buf[(from - offset) as usize..(to - offset) as usize]
                    .copy_from_slice(&bytes[(from - at) as usize..(to - at) as usize]);
            }
        }
        Ok(n)
    }
    fn available(&self) -> u64 {
        u64::MAX
    }
    fn len(&self) -> Option<u64> {
        Some(u64::MAX)
    }
}

/// Two headers each declaring the largest data area: the second one's end
/// is past the top of a u64. That is a header no source can satisfy, so
/// it is refused, never wrapped into a range that ends before it starts.
fn two_huge_members() -> Sparse {
    let head = one_huge_member();
    // Where the first member's data area ends: the header just written,
    // then its declared data.
    let far_at = head.len() as u64 + i64::MAX as u64;
    Sparse {
        head,
        far: file5(b"second", i64::MAX as u64),
        far_at,
    }
}

fn refused(err: &rarkit::Error) -> bool {
    matches!(err.kind(), ErrorKind::Truncated | ErrorKind::Corrupt(_))
}

#[test]
fn a_second_data_area_past_the_top_of_a_u64_is_refused_by_open() {
    let src: Arc<dyn RangeSource> = Arc::new(two_huge_members());
    match Archive::open(src, &ReadOptions::default()) {
        Err(err) => assert!(refused(&err), "{:?}", err.kind()),
        Ok(archive) => panic!("opened {} members", archive.members().count()),
    }
}
