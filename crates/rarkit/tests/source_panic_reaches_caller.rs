//! A caller's own panic inside its `RangeSource` reaches the caller
//! unchanged (SPEC-API 2.1, claim 1): the payload the source panicked
//! with, from every reader the engine starts on a stored member, and never
//! a hang, a verdict or an error in its place.
//!
//! The source here serves a set built in memory and panics with
//! [`Boom`] once a read reaches a chosen offset inside the big member. Each
//! read runs on a thread of its own under a deadline, so a read that loops
//! fails the test instead of hanging it.
//!
//! The knobs are one word each for the process, because a worker reads
//! them, so every test here holds [`KNOB`] while it reads.

#![cfg(feature = "test-support")]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rarkit::{
    extract, extract_parallel, probe, ChecksumKind, Disposition, MemberInfo, MemberOutcome,
    MemberSpec, ParallelSink, Payload, Progress, RangeSource, ReadOptions, Result, WriteMethod,
    WriteOptions, Writer,
};

static KNOB: Mutex<()> = Mutex::new(());

/// The caller's own payload.
#[derive(Debug, PartialEq)]
struct Boom(u32);

const BIG: usize = (40 << 20) + 5;

fn noise(seed: u64, n: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

/// One stored member of [`BIG`] bytes under `checksum`, in one archive.
fn set(checksum: ChecksumKind) -> Vec<u8> {
    let mut writer = Writer::new(WriteOptions {
        method: WriteMethod::Stored,
        checksum,
        ..WriteOptions::default()
    })
    .expect("options");
    let data = noise(7, BIG);
    writer
        .add(MemberSpec {
            name: b"Full.mkv",
            payload: Payload::Bytes(&data),
            mtime: None,
            attributes: 0,
            host_os: rarkit::HostOs::Unix,
            is_directory: false,
        })
        .expect("add");
    let mut one = Vec::new();
    writer.finish_into(&mut one).expect("finish");
    one
}

/// What a read through [`Trip`] does at an offset.
#[derive(Clone, Copy, Debug)]
enum Then {
    /// Panics with [`Boom`] for any read reaching `at` or past it.
    PanicFrom(u64),
    /// Answers `Ok(0)` for a read starting in `[from, to)`, and panics
    /// with [`Boom`], after a pause, for any read starting at `to` or past
    /// it: a short piece ahead of a piece that panics later.
    ShortThenPanic { from: u64, to: u64 },
}

struct Trip {
    bytes: Vec<u8>,
    then: Then,
    reads: AtomicU64,
    /// Whether a read panicked.
    tripped: AtomicBool,
}

impl RangeSource for Trip {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        match self.then {
            Then::PanicFrom(at) => {
                if offset + buf.len() as u64 > at {
                    self.tripped.store(true, Ordering::SeqCst);
                    std::panic::panic_any(Boom(42));
                }
            }
            Then::ShortThenPanic { from, to } => {
                if offset >= to {
                    self.tripped.store(true, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(300));
                    std::panic::panic_any(Boom(43));
                }
                if offset >= from {
                    return Ok(0);
                }
            }
        }
        let at = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(self.bytes.len());
        let take = buf.len().min(self.bytes.len() - at);
        buf[..take].copy_from_slice(&self.bytes[at..at + take]);
        Ok(take)
    }
    fn len(&self) -> Option<u64> {
        Some(self.bytes.len() as u64)
    }
    fn available(&self) -> u64 {
        self.bytes.len() as u64
    }
}

struct Null;
impl std::io::Write for Null {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum By {
    Walk,
    Pool,
}

struct Both {
    verify: bool,
}

impl rarkit::Sink for Both {
    type Out = Null;
    fn open(&mut self, _member: &MemberInfo<'_>) -> Result<Disposition<Null>> {
        Ok(if self.verify {
            Disposition::Verify
        } else {
            Disposition::Write(Null)
        })
    }
    fn close(
        &mut self,
        _member: &MemberInfo<'_>,
        _out: Option<Null>,
        _outcome: &MemberOutcome,
    ) -> Result<()> {
        Ok(())
    }
}

impl ParallelSink for Both {
    type Out = Null;
    fn open(&self, _member: &MemberInfo<'_>) -> Result<Disposition<Null>> {
        Ok(if self.verify {
            Disposition::Verify
        } else {
            Disposition::Write(Null)
        })
    }
    fn close(
        &self,
        _member: &MemberInfo<'_>,
        _out: Option<Null>,
        _outcome: &MemberOutcome,
    ) -> Result<()> {
        Ok(())
    }
}

/// What one read came to: the caller's payload, another panic, or the
/// read's own answer.
#[derive(Debug, PartialEq)]
enum Came {
    Payload(Boom),
    OtherPanic(String),
    Answer(String),
}

/// One read of `bytes` through [`Trip`] on a thread of its own, under a
/// deadline, and whether any read panicked. The caller holds [`KNOB`] and
/// has set the knobs.
fn read(bytes: &[u8], then: Then, by: By, verify: bool) -> (Came, bool) {
    let source = Arc::new(Trip {
        bytes: bytes.to_vec(),
        then,
        reads: AtomicU64::new(0),
        tripped: AtomicBool::new(false),
    });
    let watch = Arc::clone(&source);
    let (tx, rx) = channel();
    let worker = std::thread::spawn(move || {
        let options = ReadOptions::default()
            .with_workers(Some(8))
            .with_sink_is_file(Some(true));
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let sources = vec![source as Arc<dyn RangeSource>];
            match by {
                By::Walk => {
                    struct Quiet;
                    impl Progress for Quiet {}
                    extract(sources, &options, &mut Both { verify }, &mut Quiet)
                }
                By::Pool => extract_parallel(sources, &options, &Both { verify }, 8),
            }
        }));
        let came = match caught {
            Ok(answer) => Came::Answer(format!(
                "{:?}",
                answer.map_err(|e| format!("{:?}", e.kind()))
            )),
            Err(payload) => match payload.downcast::<Boom>() {
                Ok(boom) => Came::Payload(*boom),
                Err(other) => Came::OtherPanic(
                    other
                        .downcast_ref::<&str>()
                        .map(|s| s.to_string())
                        .or_else(|| other.downcast_ref::<String>().cloned())
                        .unwrap_or_default(),
                ),
            },
        };
        let _ = tx.send(came);
    });
    match rx.recv_timeout(Duration::from_secs(60)) {
        Ok(came) => {
            let _ = worker.join();
            (came, watch.tripped.load(Ordering::SeqCst))
        }
        Err(RecvTimeoutError::Timeout) => panic!("{by:?} {then:?}: the read hangs"),
        Err(RecvTimeoutError::Disconnected) => panic!("{by:?} {then:?}: the reader thread died"),
    }
}

fn knobs_off() {
    probe::set_b2sp_cut(None, false);
    probe::set_b2sp_cut_walk(None);
    probe::set_stored_cut(None, None);
    probe::set_stored_cut_when(0);
    probe::set_job_wide_write(None);
    probe::set_job_wide_written(0);
}

/// AG 2.1: a clear stored BLAKE2sp member cut by one reader in order with
/// the hasher on a lane or on the reader (`read::handed::cut_hashed_here`),
/// by the walk and by a pool worker. A panic in the middle of the member
/// reaches the caller; before, the reader's thread was joined and its panic
/// dropped.
#[test]
fn a_panic_under_the_hashed_cut_reaches_the_caller() {
    let _knob = KNOB.lock().unwrap_or_else(|e| e.into_inner());
    let bytes = set(ChecksumKind::Blake2sp);
    let mut wrong = Vec::new();
    for by in [By::Walk, By::Pool] {
        for lane in [true, false] {
            for at in [(BIG / 2) as u64, 1 << 20] {
                probe::set_stored_cut(Some(true), None);
                probe::set_stored_cut_when(1);
                probe::set_job_wide_write(Some(false));
                probe::set_job_wide_written(1);
                probe::set_b2sp_cut(Some(true), lane);
                probe::set_b2sp_cut_walk(Some(by == By::Walk));
                probe::reset_b2sp_cuts();
                let (came, _) = read(&bytes, Then::PanicFrom(at), by, false);
                let cuts = probe::b2sp_cuts();
                knobs_off();
                if came != Came::Payload(Boom(42)) {
                    wrong.push(format!("{by:?} lane {lane} at {at} cuts {cuts}: {came:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// AG 2.3: a stored member read wide (pieces read at once by a team of
/// readers) by the walk and by a pool worker, verified and written: a
/// panic reaches the caller with ITS payload, and so does a panic of a
/// later piece read while an earlier piece came back short.
#[test]
fn a_panic_reading_wide_keeps_its_payload() {
    let _knob = KNOB.lock().unwrap_or_else(|e| e.into_inner());
    let mut wrong = Vec::new();
    let mut reached = 0;
    for checksum in [ChecksumKind::Crc32, ChecksumKind::Blake2sp] {
        let bytes = set(checksum);
        let mid = (BIG / 2) as u64;
        for then in [
            Then::PanicFrom(mid),
            Then::ShortThenPanic {
                from: mid,
                to: mid + (4 << 20),
            },
        ] {
            for by in [By::Walk, By::Pool] {
                for verify in [true, false] {
                    knobs_off();
                    let (came, tripped) = read(&bytes, then, by, verify);
                    let want = match then {
                        Then::PanicFrom(_) => Boom(42),
                        Then::ShortThenPanic { .. } => Boom(43),
                    };
                    // A read that never reached the panicking piece (one
                    // reader in order stops at the short one) answers.
                    if tripped && matches!(then, Then::ShortThenPanic { .. }) {
                        reached += 1;
                    }
                    let fine = if tripped {
                        came == Came::Payload(want)
                    } else {
                        matches!(came, Came::Answer(_))
                    };
                    if !fine {
                        wrong.push(format!(
                            "{checksum:?} {then:?} {by:?} verify {verify} tripped {tripped}: {came:?}"
                        ));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // Some arm read the piece past the short one, so the case is not
    // passed by reading in order alone.
    assert!(reached > 0, "no arm read past the short piece");
}
