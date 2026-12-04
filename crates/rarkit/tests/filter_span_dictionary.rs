//! Spec G 3.8.2 ("any choice of ranges and transforms the reader can
//! undo") against SPEC-H2 3.6's window `W = max(D, 256 KiB)`: a filter
//! span must leave the reference reader room in its window, so at a
//! dictionary of 128 or 256 KiB the writer may not give a span the
//! format's longest length (0x3ffff) when a match runs on across its end.
//!
//! Spec G 3.8.2 adds the rule this test pins: a 262,144 byte member whose first
//! 240,000 bytes are a smooth two channel 16 bit ramp (a delta pays) and
//! whose tail is zeros, written at `-md128k` or `-md256k` with filters on,
//! made an archive reference `unrar t` failed with a checksum error while
//! rarkit's own reader passed it.
//!
//! The judge is reference `unrar` 7.23 (`t`, both streams read: it can
//! print an error on stderr and still exit 0). Where it is not on PATH
//! the test says so and checks rarkit's reader alone.

use std::io::Write as _;
use std::process::Command;
use std::sync::Arc;

use rarkit::{
    extract, Disposition, FilterPolicy, MemberInfo, MemberOutcome, MemberSpec, Payload,
    RangeSource, ReadOptions, Sink, WriteMethod, WriteOptions, Writer,
};

/// The body of the sweep's input: `len` bytes of two interleaved 16 bit
/// little endian channels, each a slow ramp.
fn ramp(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 4);
    let mut i: i64 = 0;
    while out.len() < len {
        let a = ((i * 3) % 30_000 - 15_000) as i16;
        let b = (12_000 - (i * 2) % 24_000) as i16;
        out.extend_from_slice(&a.to_le_bytes());
        out.extend_from_slice(&b.to_le_bytes());
        i += 1;
    }
    out.truncate(len);
    out
}

/// The sweep's member: 240,000 bytes of [`ramp`] then zeros to `total`.
fn member(total: usize) -> Vec<u8> {
    let mut data = ramp(240_000);
    data.resize(total, 0);
    data
}

fn write(data: &[u8], level: u8, dictionary: u64, readers: bool, solid: bool) -> Vec<u8> {
    let options = WriteOptions {
        method: WriteMethod::Compressed {
            level,
            dictionary: Some(dictionary),
        },
        filters: FilterPolicy::Detect,
        solid,
        ..WriteOptions::default()
    };
    let mut writer = Writer::new(options).expect("options");
    let mut cursor = std::io::Cursor::new(data);
    let payload = if readers {
        Payload::Reader {
            reader: &mut cursor,
            size: data.len() as u64,
            crc32: None,
        }
    } else {
        Payload::Bytes(data)
    };
    writer
        .add(MemberSpec {
            name: b"q.bin",
            payload,
            mtime: None,
            attributes: 0o644,
            host_os: rarkit::HostOs::Unix,
            is_directory: false,
        })
        .expect("add");
    let mut out = Vec::new();
    writer.finish_into(&mut out).expect("finish");
    out
}

#[derive(Default)]
struct Collect(Vec<u8>);

impl Sink for Collect {
    type Out = Vec<u8>;

    fn open(&mut self, _member: &MemberInfo<'_>) -> rarkit::Result<Disposition<Vec<u8>>> {
        Ok(Disposition::Write(Vec::new()))
    }

    fn close(
        &mut self,
        _member: &MemberInfo<'_>,
        out: Option<Vec<u8>>,
        outcome: &MemberOutcome,
    ) -> rarkit::Result<()> {
        assert_eq!(outcome.checksum_ok, Some(true), "rarkit: checksum");
        self.0.extend(out.unwrap_or_default());
        Ok(())
    }
}

struct NoProgress;

impl rarkit::Progress for NoProgress {}

fn unrar_on_path() -> bool {
    Command::new("unrar")
        .arg("-iver")
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

/// Reference `unrar t`'s verdict: exit 0, "All OK" on stdout and nothing
/// on stderr.
fn unrar_tests_clean(archive: &[u8], what: &str) -> Result<(), String> {
    let dir = std::env::temp_dir().join(format!(
        "rarkit-filter-span-{}-{}",
        what.replace(|c: char| !c.is_ascii_alphanumeric(), "-"),
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a work directory");
    let path = dir.join("q.rar");
    std::fs::File::create(&path)
        .and_then(|mut f| f.write_all(archive))
        .expect("the archive");
    let run = Command::new("unrar")
        .arg("t")
        .arg(&path)
        .output()
        .expect("unrar runs");
    let _ = std::fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&run.stdout);
    let stderr = String::from_utf8_lossy(&run.stderr);
    if run.status.success() && stdout.contains("All OK") && stderr.trim().is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{what}: unrar t exit {:?}\n{stdout}\n{stderr}",
            run.status.code()
        ))
    }
}

/// Every cell: rarkit reads it back, and reference `unrar t` passes it.
fn judge(cells: &[(usize, u8, u64, bool, bool)]) {
    let unrar = unrar_on_path();
    if !unrar {
        eprintln!("reference unrar is not on PATH: rarkit's reader only");
    }
    let mut failed = Vec::new();
    for &(total, level, dictionary, readers, solid) in cells {
        let what = format!(
            "{total} bytes m{level} md{}k readers {readers} solid {solid}",
            dictionary >> 10
        );
        let data = member(total);
        let archive = write(&data, level, dictionary, readers, solid);
        let sources: Vec<Arc<dyn RangeSource>> = vec![Arc::new(archive.clone())];
        let mut sink = Collect::default();
        extract(sources, &ReadOptions::default(), &mut sink, &mut NoProgress)
            .unwrap_or_else(|e| panic!("{what}: rarkit could not read it back: {e}"));
        assert!(sink.0 == data, "{what}: rarkit gave other bytes back");
        if unrar {
            if let Err(e) = unrar_tests_clean(&archive, &what) {
                failed.push(e);
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// The parse block, 0x40000 bytes (spec H3).
const BLOCK: usize = 0x40000;

/// The item's own input, and its body with a zero tail of exactly one
/// parse block and of one byte more, at levels 2 to 5 and dictionaries
/// of 128 and 256 KiB.
#[test]
fn a_filter_span_leaves_the_reference_window_room_at_small_dictionaries() {
    let mut cells = Vec::new();
    for total in [262_144, 240_000 + BLOCK, 240_000 + BLOCK + 1] {
        for level in 2..=5 {
            for dictionary in [128 << 10, 256 << 10] {
                cells.push((total, level, dictionary, false, false));
            }
        }
    }
    judge(&cells);
}

/// The same through `Payload::Reader` (the windowed path) and in a solid
/// set.
#[test]
fn a_filter_span_leaves_room_through_a_reader_and_solid() {
    let mut cells = Vec::new();
    for dictionary in [128 << 10, 256 << 10] {
        cells.push((262_144, 3, dictionary, true, false));
        cells.push((262_144, 3, dictionary, false, true));
        cells.push((240_000 + BLOCK, 5, dictionary, true, true));
    }
    judge(&cells);
}
