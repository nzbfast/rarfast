//! Several large members written BEHIND their decodes
//! (`read::concurrent::Behind`): each member's writer owned by a thread of
//! its own while the worker that decodes the member goes on decoding.
//!
//! What may not change is everything a caller sees: every member's bytes
//! and verdict are the sequential path's, a member's `close` comes after
//! all its bytes, a caller's width of one starts no writer thread, and a
//! write the caller's writer refuses ends the operation with the caller's
//! own error, whether the decode was still running when it was refused or
//! had already handed over its last byte. The floor is lowered for the
//! fixtures (`probe::set_behind_floor`); the members are real `-m3`
//! decodes.

#![cfg(all(feature = "parallel", feature = "test-support"))]

use std::io::Write;
use std::sync::{Arc, Mutex, MutexGuard};

use rarkit::{
    extract, extract_parallel, probe, Disposition, ErrorKind, MemberInfo, MemberOutcome,
    MemberSpec, ParallelSink, Payload, RangeSource, ReadOptions, Result, Sink, WriteMethod,
    WriteOptions, Writer,
};

/// `probe::behind_taken` is PROCESS-wide, so every test here takes this.
static COUNTER: Mutex<()> = Mutex::new(());

fn counter() -> MutexGuard<'static, ()> {
    COUNTER.lock().unwrap_or_else(|e| e.into_inner())
}

const MEMBERS: usize = 4;
const MEMBER_BYTES: usize = 3 << 20;
/// The floor the fixtures run at: every member clears it but the small one.
const FLOOR: u64 = 1 << 20;

/// Half compressible, half not, so every member is a real decode.
fn body(seed: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 128);
    let mut s = 0x2026_1118_u64 ^ seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    while out.len() < len {
        s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
        out.extend_from_slice(format!("{:016x} ", s >> 24).as_bytes());
        out.extend_from_slice(b"pack my box with five dozen liquor jugs ");
        for _ in 0..4 {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
            out.extend_from_slice(&s.to_le_bytes());
        }
    }
    out.truncate(len);
    out
}

/// A non-solid `-m3` archive: [`MEMBERS`] large members with a small one
/// between the first two.
fn archive() -> Vec<u8> {
    let mut writer = Writer::new(WriteOptions {
        method: WriteMethod::Compressed {
            level: 3,
            dictionary: Some(4 << 20),
        },
        ..WriteOptions::default()
    })
    .expect("options");
    let mut members: Vec<(Vec<u8>, Vec<u8>)> = (0..MEMBERS as u64)
        .map(|i| (format!("big{i}.dat").into_bytes(), body(i, MEMBER_BYTES)))
        .collect();
    members.insert(1, (b"small.dat".to_vec(), body(99, 64 << 10)));
    for (name, bytes) in &members {
        writer
            .add(MemberSpec {
                name,
                payload: Payload::Bytes(bytes),
                mtime: None,
                attributes: 0,
                host_os: rarkit::HostOs::Unix,
                is_directory: false,
            })
            .expect("add");
    }
    let mut out = Vec::new();
    writer.finish_into(&mut out).expect("finish");
    out
}

fn sources(bytes: &[u8]) -> Vec<Arc<dyn RangeSource>> {
    vec![Arc::new(bytes.to_vec()) as Arc<dyn RangeSource>]
}

/// Every member's name, bytes and verdict, in the order closed.
type Closed = Vec<(Vec<u8>, Vec<u8>, Option<bool>)>;

#[derive(Default)]
struct Serial {
    got: Closed,
}

impl Sink for Serial {
    type Out = Vec<u8>;

    fn open(&mut self, _member: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        Ok(Disposition::Write(Vec::new()))
    }

    fn close(
        &mut self,
        member: &MemberInfo<'_>,
        out: Option<Vec<u8>>,
        outcome: &MemberOutcome,
    ) -> Result<()> {
        self.got.push((
            member.name.to_vec(),
            out.unwrap_or_default(),
            outcome.checksum_ok,
        ));
        Ok(())
    }
}

#[derive(Default)]
struct Wide {
    got: Mutex<Closed>,
}

impl ParallelSink for Wide {
    type Out = Vec<u8>;

    fn open(&self, _member: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        Ok(Disposition::Write(Vec::new()))
    }

    fn close(
        &self,
        member: &MemberInfo<'_>,
        out: Option<Vec<u8>>,
        outcome: &MemberOutcome,
    ) -> Result<()> {
        self.got.lock().unwrap_or_else(|e| e.into_inner()).push((
            member.name.to_vec(),
            out.unwrap_or_default(),
            outcome.checksum_ok,
        ));
        Ok(())
    }
}

fn sequential(bytes: &[u8]) -> Closed {
    let mut sink = Serial::default();
    extract(sources(bytes), &ReadOptions::default(), &mut sink, &mut ()).expect("sequential");
    sink.got
}

fn concurrent(bytes: &[u8], opts: &ReadOptions, breadth: usize) -> Closed {
    let sink = Wide::default();
    extract_parallel(sources(bytes), opts, &sink, breadth).expect("concurrent");
    sink.got.into_inner().unwrap_or_else(|e| e.into_inner())
}

fn width(n: usize) -> ReadOptions {
    let mut options = ReadOptions::default();
    options.workers = Some(n);
    options
}

#[test]
fn several_large_members_written_behind_give_the_sequential_answer() {
    let _one = counter();
    let bytes = archive();
    let want = sequential(&bytes);
    assert_eq!(want.len(), MEMBERS + 1);
    assert!(want.iter().all(|(_, _, ok)| *ok == Some(true)));
    probe::set_offload_floor(Some(0));
    probe::set_behind_floor(Some(FLOOR));
    let before = probe::behind_taken();
    let mut have = Vec::new();
    for _ in 0..4 {
        have = concurrent(&bytes, &width(16), MEMBERS);
        assert_eq!(
            have, want,
            "the bytes, verdicts and close order are the sequential path's"
        );
    }
    let taken = probe::behind_taken() - before;
    probe::set_behind_floor(None);
    probe::set_offload_floor(None);
    assert_eq!(have.len(), MEMBERS + 1);
    assert!(
        taken > 0,
        "no member's writes went behind it: the case did not run"
    );
}

#[test]
fn a_width_of_one_starts_no_writer_thread() {
    let _one = counter();
    let bytes = archive();
    let want = sequential(&bytes);
    probe::set_offload_floor(Some(0));
    probe::set_behind_floor(Some(FLOOR));
    let before = probe::behind_taken();
    let have = concurrent(&bytes, &width(1), MEMBERS);
    let taken = probe::behind_taken() - before;
    probe::set_behind_floor(None);
    probe::set_offload_floor(None);
    assert_eq!(have, want);
    assert_eq!(taken, 0, "a width of one has no unit to spare for a writer");
}

/// A writer that takes `ceiling` bytes and refuses the write that would
/// pass them.
struct Ceiling {
    ceiling: usize,
    taken: usize,
}

impl Write for Ceiling {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.taken + data.len() > self.ceiling {
            return Err(std::io::Error::other("full"));
        }
        self.taken += data.len();
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Every large member's writer refuses past `ceiling` bytes; the small one
/// takes everything.
struct Refusing {
    ceiling: usize,
}

impl ParallelSink for Refusing {
    type Out = Ceiling;

    fn open(&self, member: &MemberInfo<'_>) -> Result<Disposition<Ceiling>> {
        let ceiling = if member.unpacked_size.is_some_and(|n| n >= FLOOR) {
            self.ceiling
        } else {
            usize::MAX
        };
        Ok(Disposition::Write(Ceiling { ceiling, taken: 0 }))
    }

    fn close(
        &self,
        _member: &MemberInfo<'_>,
        _out: Option<Ceiling>,
        _outcome: &MemberOutcome,
    ) -> Result<()> {
        Ok(())
    }
}

#[test]
fn a_refused_write_ends_the_operation_with_the_caller_s_error() {
    let _one = counter();
    let bytes = archive();
    probe::set_offload_floor(Some(0));
    probe::set_behind_floor(Some(FLOOR));
    // Early, while the decode runs; and at the very last byte, which the
    // writer thread may meet after the decode has handed everything over.
    for ceiling in [64 << 10, MEMBER_BYTES - 1] {
        let before = probe::behind_taken();
        for _ in 0..3 {
            let err = extract_parallel(sources(&bytes), &width(16), &Refusing { ceiling }, MEMBERS)
                .expect_err("the writer refused");
            assert!(
                matches!(err.kind(), ErrorKind::Caller),
                "ceiling {ceiling}: the caller's error, got {err}"
            );
        }
        if ceiling > FLOOR as usize {
            assert!(
                probe::behind_taken() > before,
                "the late refusal never met a writer thread: the case did not run"
            );
        }
    }
    probe::set_behind_floor(None);
    probe::set_offload_floor(None);
}
