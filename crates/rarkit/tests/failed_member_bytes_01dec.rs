//! A member that fails part way: what its writer is given, and what
//! `MemberOutcome::bytes` says it was given (the 1.0.0 known issue, fixed
//! 1 Dec 2026).
//!
//! The rules:
//!
//! - SPEC-API 4.4 and 8.4.1 (item 3's refusal, item 7's exits): the bytes
//!   a failed member delivered before its failure are COUNTED in its
//!   `MemberOutcome`; the library has handed them on and cannot take them
//!   back. So `bytes` is what the sink's writer accepted, no more and no
//!   less, on every path.
//! - Spec F 3.7.7 B1 and B2: what a writer is offered is a true prefix of
//!   the member, and a source that ends inside a CLEAR member delivers
//!   every byte it gave, to the byte it ended at, "the same whatever the
//!   means". So for a clear stored member cut short the amount is fixed.
//! - SPEC-API 8.4.1 (f): for any other member that fails part way, "how
//!   many may move with the width". The amount is left open, and these
//!   tests do not pin it; they pin the count's truth and the prefix.
//!
//! What was wrong: the serial driver's overlapped write (`read::seam`, the
//! decode-ahead thread engaged at a width of two or more) dropped the
//! buffer it was filling when its member ended on an error, though those
//! bytes were already counted as written. A cut clear stored member then
//! delivered every byte at a width of one and in the pool, and fewer at a
//! width of two and up (39,845,888 of 40,000,000 at the default
//! read-ahead, 33,554,432 at 64 MiB, measured before the fix); a member
//! closed failed there counted bytes its writer never received.
//!
//! The grid: `extract` and `extract_parallel`, at widths 1, 2 and 8, with
//! the library's defaults and again with `sink_is_file(Some(true))` and a
//! 6 MiB read-ahead, which is what engages the seam at these sizes.

#![cfg(feature = "parallel")]

use std::io::{self, Write};
use std::ops::Range;
use std::sync::{Arc, Mutex};

use rarkit::{
    extract, extract_parallel, Archive, Disposition, ErrorKind, ExtractReport, HostOs, MemberInfo,
    MemberOutcome, MemberSpec, MemoryPolicy, ParallelSink, Payload, RangeSource, ReadOptions,
    Result, Sink, WriteFormat, WriteMethod, WriteOptions, Writer,
};

/// Text that packs, so a compressed member's packed bytes are dense.
fn text(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(len + 16);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(format!("w{} ", x % 5000).as_bytes());
        if x.is_multiple_of(7) {
            out.push((x >> 20) as u8);
        }
    }
    out.truncate(len);
    out
}

fn bodies() -> Vec<Vec<u8>> {
    vec![
        text(1, 200_000),
        text(2, 4_000_000),
        text(3, 300_000),
        text(4, 1_000_000),
    ]
}

fn written(method: WriteMethod, solid: bool, volume: Option<u64>) -> Vec<Vec<u8>> {
    let mut writer = Writer::new(WriteOptions {
        format: WriteFormat::Rar5,
        method,
        solid,
        volume_file_size: volume,
        host_os: HostOs::Unix,
        ..WriteOptions::default()
    })
    .expect("options");
    let bodies = bodies();
    let names: Vec<String> = (0..bodies.len()).map(|i| format!("m{i}")).collect();
    for (name, body) in names.iter().zip(&bodies) {
        writer
            .add(MemberSpec {
                name: name.as_bytes(),
                payload: Payload::Bytes(body),
                mtime: None,
                attributes: 0o100644,
                host_os: HostOs::Unix,
                is_directory: false,
            })
            .expect("add");
    }
    if volume.is_some() {
        let mut vols: Vec<Vec<u8>> = Vec::new();
        writer.finish_volumes(&mut vols).expect("volumes");
        vols
    } else {
        let mut out = io::Cursor::new(Vec::new());
        writer.finish_seek(&mut out).expect("finish");
        vec![out.into_inner()]
    }
}

type Got = Arc<Mutex<Vec<u8>>>;

/// A writer that keeps every byte it ACCEPTS.
struct Keeping(Got);

impl Write for Keeping {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// One member closed: its index, verdict, the outcome's count, and what
/// its writer accepted.
struct Closed {
    index: usize,
    checksum_ok: Option<bool>,
    counted: u64,
    accepted: Vec<u8>,
}

/// Every member opened (with what its writer holds now) and every member
/// closed.
#[derive(Default)]
struct Rec {
    opened: Mutex<Vec<(usize, Got)>>,
    closed: Mutex<Vec<Closed>>,
}

fn index_of(member: &MemberInfo<'_>) -> usize {
    std::str::from_utf8(&member.name[1..])
        .unwrap()
        .parse()
        .unwrap()
}

impl Rec {
    fn open(&self, member: &MemberInfo<'_>) -> Disposition<Keeping> {
        let got = Got::default();
        self.opened
            .lock()
            .unwrap()
            .push((index_of(member), Arc::clone(&got)));
        Disposition::Write(Keeping(got))
    }

    fn close(&self, member: &MemberInfo<'_>, out: Option<Keeping>, outcome: &MemberOutcome) {
        let accepted = out.map(|k| k.0.lock().unwrap().clone()).unwrap_or_default();
        self.closed.lock().unwrap().push(Closed {
            index: index_of(member),
            checksum_ok: outcome.checksum_ok,
            counted: outcome.bytes,
            accepted,
        });
    }

    /// What member `index`'s writer holds, closed or not.
    fn held(&self, index: usize) -> Option<Vec<u8>> {
        let opened = self.opened.lock().unwrap();
        opened
            .iter()
            .find(|(i, _)| *i == index)
            .map(|(_, got)| got.lock().unwrap().clone())
    }
}

impl Sink for &Rec {
    type Out = Keeping;
    fn open(&mut self, member: &MemberInfo<'_>) -> Result<Disposition<Keeping>> {
        Ok(Rec::open(self, member))
    }
    fn close(
        &mut self,
        member: &MemberInfo<'_>,
        out: Option<Keeping>,
        outcome: &MemberOutcome,
    ) -> Result<()> {
        Rec::close(self, member, out, outcome);
        Ok(())
    }
}

impl ParallelSink for Rec {
    type Out = Keeping;
    fn open(&self, member: &MemberInfo<'_>) -> Result<Disposition<Keeping>> {
        Ok(Rec::open(self, member))
    }
    fn close(
        &self,
        member: &MemberInfo<'_>,
        out: Option<Keeping>,
        outcome: &MemberOutcome,
    ) -> Result<()> {
        Rec::close(self, member, out, outcome);
        Ok(())
    }
}

fn sources(vols: &[Vec<u8>]) -> Vec<Arc<dyn RangeSource>> {
    vols.iter()
        .map(|v| Arc::new(v.clone()) as Arc<dyn RangeSource>)
        .collect()
}

/// Where member `index`'s data sits: (volume, range), in order.
fn fragments(vols: &[Vec<u8>], index: usize) -> Vec<(usize, Range<u64>)> {
    let name = format!("m{index}");
    let mut out = Vec::new();
    for (v, vol) in vols.iter().enumerate() {
        let src: Arc<dyn RangeSource> = Arc::new(vol.clone());
        let archive = Archive::open(src, &ReadOptions::default()).expect("open a volume");
        for member in archive.members() {
            if member.name == name.as_bytes() {
                out.push((v, member.data.clone()));
            }
        }
    }
    out
}

/// One run of the grid: its label, and what it returned.
struct Run {
    label: String,
    result: Result<ExtractReport>,
    rec: Rec,
}

/// Every cell of the grid over `vols`.
fn grid(vols: &[Vec<u8>]) -> Vec<Run> {
    let mut runs = Vec::new();
    for width in [1usize, 2, 8] {
        for seam in [false, true] {
            let mut opts = ReadOptions::default().with_workers(Some(width));
            if seam {
                let memory = MemoryPolicy {
                    read_ahead: 6 << 20,
                    ..MemoryPolicy::default()
                };
                opts = opts.with_sink_is_file(Some(true)).with_memory(memory);
            }
            let rec = Rec::default();
            let result = extract(sources(vols), &opts, &mut &rec, &mut ());
            runs.push(Run {
                label: format!("extract width {width} seam-eligible {seam}"),
                result,
                rec,
            });
            let rec = Rec::default();
            let result = extract_parallel(sources(vols), &opts, &rec, width);
            runs.push(Run {
                label: format!("extract_parallel width {width} seam-eligible {seam}"),
                result,
                rec,
            });
        }
    }
    runs
}

/// Every member closed in `run` counted exactly what its writer accepted.
fn counts_are_true(shape: &str, run: &Run) {
    for closed in run.rec.closed.lock().unwrap().iter() {
        assert_eq!(
            closed.counted,
            closed.accepted.len() as u64,
            "{shape}, {}: m{} counted {} bytes, its writer accepted {}",
            run.label,
            closed.index,
            closed.counted,
            closed.accepted.len()
        );
    }
}

/// The set cut `at` bytes into member 1's packed data, counted over its
/// fragments: the volumes before the cut whole, the cut one ending there.
fn cut_into_member_1(vols: &[Vec<u8>], at: u64) -> Vec<Vec<u8>> {
    let mut before = 0u64;
    for (volume, range) in fragments(vols, 1) {
        let len = range.end - range.start;
        if at < before + len {
            let mut cut = vols[..=volume].to_vec();
            cut[volume].truncate((range.start + (at - before)) as usize);
            return cut;
        }
        before += len;
    }
    panic!("the cut lies past member 1");
}

/// Spec F 3.7.7 B2: a clear stored member whose source ends inside it
/// delivers every byte the source gave, at every width, on both entry
/// points and through the seam. The operation ends `Truncated` with no
/// `close` for it (SPEC-API 4.4), so what is pinned is what its writer
/// holds.
#[test]
fn a_clear_stored_member_cut_short_delivers_every_byte_it_held() {
    let body = &bodies()[1];
    // Unaligned to any buffer, and past the first volume's end in the set.
    let held = 2_345_679u64;
    for (shape, solid, volume) in [
        ("stored", false, None),
        ("stored solid", true, None),
        ("stored volumes", false, Some(1_500_000u64)),
    ] {
        let vols = written(WriteMethod::Stored, solid, volume);
        let cut = cut_into_member_1(&vols, held);
        for run in grid(&cut) {
            let kind = run.result.as_ref().err().map(|e| e.kind());
            assert!(
                matches!(kind, Some(ErrorKind::Truncated)),
                "{shape}, {}: {kind:?}",
                run.label
            );
            counts_are_true(shape, &run);
            let got = run.rec.held(1).expect("member 1 was opened");
            assert_eq!(
                got.len() as u64,
                held,
                "{shape}, {}: member 1's writer holds {} of the {held} bytes the archive holds",
                run.label,
                got.len()
            );
            assert!(
                got[..] == body[..got.len()],
                "{shape}, {}: a true prefix",
                run.label
            );
        }
    }
}

/// A compressed member whose source ends inside it: its writer holds a
/// true prefix (spec F 3.7.7 B1). How long is open (SPEC-API 8.4.1 (f))
/// and not pinned.
#[test]
fn a_compressed_member_cut_short_delivers_a_true_prefix() {
    let body = &bodies()[1];
    let m3 = WriteMethod::Compressed {
        level: 3,
        dictionary: Some(1 << 22),
    };
    for (shape, solid, volume) in [
        ("m3", false, None),
        ("m3 solid", true, None),
        ("m3 volumes", false, Some(500_000u64)),
    ] {
        let vols = written(m3, solid, volume);
        let packed: u64 = fragments(&vols, 1)
            .iter()
            .map(|(_, r)| r.end - r.start)
            .sum();
        let cut = cut_into_member_1(&vols, packed * 3 / 5 + 7);
        for run in grid(&cut) {
            let kind = run.result.as_ref().err().map(|e| e.kind());
            assert!(
                matches!(kind, Some(ErrorKind::Truncated)),
                "{shape}, {}: {kind:?}",
                run.label
            );
            counts_are_true(shape, &run);
            let got = run.rec.held(1).expect("member 1 was opened");
            assert!(
                got.len() < body.len() && got[..] == body[..got.len()],
                "{shape}, {}: {} bytes, not a true prefix",
                run.label,
                got.len()
            );
        }
    }
}

/// A member whose data is damaged part way is closed failed, and its
/// `MemberOutcome::bytes` is exactly what its writer accepted, on every
/// path; so is every other member's, the members after it in a solid
/// chain included.
#[test]
fn a_member_that_fails_part_way_counts_exactly_what_its_writer_accepted() {
    let m3 = WriteMethod::Compressed {
        level: 3,
        dictionary: Some(1 << 22),
    };
    for (shape, method, solid, volume) in [
        ("stored", WriteMethod::Stored, false, None),
        (
            "stored volumes",
            WriteMethod::Stored,
            false,
            Some(1_500_000u64),
        ),
        ("m3", m3, false, None),
        ("m3 solid", m3, true, None),
        ("m3 volumes", m3, false, Some(500_000u64)),
    ] {
        let vols = written(method, solid, volume);
        let (volume, range) = fragments(&vols, 1)[0].clone();
        let mut damaged = vols.clone();
        let at = (range.start + (range.end - range.start) * 2 / 5) as usize;
        let span = ((range.end - range.start) as usize / 4).min(65_536);
        let mut x = 0x1234_5678_9abc_def1u64;
        for byte in &mut damaged[volume][at..at + span] {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *byte = x as u8;
        }
        for run in grid(&damaged) {
            assert!(
                run.result.is_ok(),
                "{shape}, {}: {:?}",
                run.label,
                run.result.err()
            );
            counts_are_true(shape, &run);
            let closed = run.rec.closed.lock().unwrap();
            let one = closed
                .iter()
                .find(|c| c.index == 1)
                .expect("member 1 closed");
            assert_eq!(one.checksum_ok, Some(false), "{shape}, {}", run.label);
        }
    }
}
