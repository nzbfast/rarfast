//! The extract driver's order and endings, from the 19 Nov 2026 bug
//! sweep: READ-3, READ-4, READ-5 and READ-6,
//! and the 18 Nov items 9 and 12 it carried. Each test fails on
//! the tree before the fix.
//!
//! - READ-3: the solid path's walk stops after the caller's error (spec F
//!   3.7.7 S10, SPEC-API 4.4).
//! - READ-4: the solid path asks for volume `k + 1` only after volume `k`'s
//!   bytes are delivered, unless the caller said its volumes are present,
//!   and tells `volume_done` after the bytes it ends (SPEC-API 5.3, spec F
//!   3.7.3).
//! - READ-5: a member declaring no bytes passes on every entry point as on
//!   the sequential one (spec F 3.6.3 item 4).
//! - READ-6: a split member closes on its LAST fragment's info on every
//!   entry point (spec F 3.5.6, SPEC-API 4.4).
//! - READ-10 is pinned beside the cutter it is about, in
//!   `read::handed`'s `a_writer_that_refused_is_offered_nothing_again`.
//! - 18 Nov item 9: a first member that has arrived whole is opened before
//!   the bytes after it arrive (SPEC-API 3.1).
//! - 18 Nov item 12: nothing is said of a volume after its `volume_done`,
//!   and an error from `released` is never dropped (SPEC-API 4.4, spec F
//!   3.7.3).
//!
//! In a test binary of its own because the dials it sets are per thread.

#![cfg(all(feature = "parallel", feature = "test-support"))]

use std::io::{self, Write};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use rarkit::{
    Archive, Checksum, Disposition, Error, ErrorKind, HostOs, MemberInfo, MemberOutcome,
    MemberSpec, ParallelSink, Payload, Progress, RangeSource, ReadOptions, Result, Sink, Volumes,
    WriteFormat, WriteMethod, WriteOptions, Writer,
};

type Log = Arc<Mutex<Vec<String>>>;

fn push(log: &Log, line: String) {
    log.lock().expect("log").push(line);
}

/// Bytes that barely pack: a xorshift stream.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// A RAR 5 set of the members `bodies`, written by this crate.
fn written(
    bodies: &[Vec<u8>],
    method: WriteMethod,
    solid: bool,
    volume: Option<u64>,
) -> Vec<Vec<u8>> {
    let mut writer = Writer::new(WriteOptions {
        format: WriteFormat::Rar5,
        method,
        solid,
        volume_file_size: volume,
        host_os: HostOs::Unix,
        ..WriteOptions::default()
    })
    .expect("the writer takes these options");
    let names: Vec<String> = (0..bodies.len()).map(|i| format!("m{i:02}")).collect();
    for (name, body) in names.iter().zip(bodies) {
        writer
            .add(MemberSpec {
                name: name.as_bytes(),
                payload: Payload::Bytes(body),
                mtime: None,
                attributes: 0o100644,
                host_os: HostOs::Unix,
                is_directory: false,
            })
            .expect("the writer takes the member");
    }
    if volume.is_some() {
        let mut vols: Vec<Vec<u8>> = Vec::new();
        writer
            .finish_volumes(&mut vols)
            .expect("the set is written");
        vols
    } else {
        let mut out = io::Cursor::new(Vec::new());
        writer
            .finish_seek(&mut out)
            .expect("the archive is written");
        vec![out.into_inner()]
    }
}

fn sources(vols: &[Vec<u8>]) -> Vec<Arc<dyn RangeSource>> {
    vols.iter()
        .map(|v| Arc::new(v.clone()) as Arc<dyn RangeSource>)
        .collect()
}

/// A provider that logs each volume it is asked for.
struct Asked {
    vols: Vec<Vec<u8>>,
    log: Log,
}

impl Volumes for Asked {
    fn volume(&mut self, index: u32) -> Result<Option<Arc<dyn RangeSource>>> {
        push(&self.log, format!("volume({index})"));
        Ok(self
            .vols
            .get(index as usize)
            .map(|v| Arc::new(v.clone()) as Arc<dyn RangeSource>))
    }
}

/// A writer that logs each write's length.
struct LogWriter {
    name: String,
    log: Log,
}

impl Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        push(&self.log, format!("write({}:{})", self.name, buf.len()));
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A sink and progress that log every call, in one order.
struct Timeline {
    log: Log,
}

impl Sink for Timeline {
    type Out = LogWriter;
    fn open(&mut self, m: &MemberInfo<'_>) -> Result<Disposition<LogWriter>> {
        let name = String::from_utf8_lossy(m.name).into_owned();
        push(&self.log, format!("open({name})"));
        Ok(Disposition::Write(LogWriter {
            name,
            log: Arc::clone(&self.log),
        }))
    }
    fn close(
        &mut self,
        m: &MemberInfo<'_>,
        _o: Option<LogWriter>,
        _r: &MemberOutcome,
    ) -> Result<()> {
        push(
            &self.log,
            format!("close({})", String::from_utf8_lossy(m.name)),
        );
        Ok(())
    }
}

impl Progress for Timeline {
    fn volume_done(&mut self, volume: u32) -> Result<()> {
        push(&self.log, format!("volume_done({volume})"));
        Ok(())
    }
}

/// The calls a read of `vols` makes, through the solid path at a width of
/// four or the sequential walk at one.
fn timeline(vols: &[Vec<u8>], width: usize, present: bool) -> Vec<String> {
    rarkit::probe::set_solid_ahead(Some(true));
    let log = Log::default();
    let mut sink = Timeline {
        log: Arc::clone(&log),
    };
    let mut progress = Timeline {
        log: Arc::clone(&log),
    };
    let opts = ReadOptions::default()
        .with_workers(Some(width))
        .with_sink_is_file(Some(true))
        .with_volumes_present(present);
    rarkit::extract(
        Asked {
            vols: vols.to_vec(),
            log: Arc::clone(&log),
        },
        &opts,
        &mut sink,
        &mut progress,
    )
    .expect("the set reads");
    rarkit::probe::set_solid_ahead(None);
    let lines = log.lock().expect("log").clone();
    lines
}

/// Writes joined: how a member's bytes are cut into writes is not the
/// contract, their place among the other calls is.
fn joined(lines: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in lines {
        if let (Some(rest), Some(last)) = (line.strip_prefix("write("), out.last_mut()) {
            if let Some(prev) = last.strip_prefix("write(") {
                let (name, n) = rest.trim_end_matches(')').split_once(':').expect("write");
                let (pname, pn) = prev.trim_end_matches(')').split_once(':').expect("write");
                if name == pname {
                    let sum: u64 = n.parse::<u64>().expect("n") + pn.parse::<u64>().expect("n");
                    *last = format!("write({name}:{sum})");
                    continue;
                }
            }
        }
        out.push(line.clone());
    }
    out
}

/// A solid set of several volumes whose members do not span them, and one
/// whose member of a few hundred bytes does: the two shapes of READ-4.
fn solid_sets() -> Vec<Vec<Vec<u8>>> {
    let small: Vec<Vec<u8>> = (0..12).map(|i| noise(100 + i, 220)).collect();
    let spanning = vec![noise(7, 700)];
    vec![
        written(&small, WriteMethod::Stored, true, Some(1500)),
        written(&spanning, WriteMethod::Stored, true, Some(400)),
        written(
            &small,
            WriteMethod::Compressed {
                level: 3,
                dictionary: None,
            },
            true,
            Some(1500),
        ),
    ]
}

/// READ-4: a caller that has not said its volumes are present sees the
/// solid path make exactly the sequential walk's calls, in its order: no
/// volume asked for before the last one's bytes are delivered, and no
/// `volume_done` before them.
#[test]
fn the_solid_path_asks_for_the_next_volume_only_after_this_one_is_delivered() {
    for vols in solid_sets() {
        assert!(vols.len() >= 2, "the set spans volumes");
        let walk = joined(&timeline(&vols, 1, false));
        let ahead = joined(&timeline(&vols, 4, false));
        assert_eq!(ahead, walk, "the solid path moved a call");
    }
}

/// READ-4, the order that holds whatever the caller said: `volume_done`
/// follows the bytes of the volume it ends. A caller with its volumes
/// present may be asked for a volume early, and nothing else moves.
#[test]
fn volume_done_follows_the_bytes_of_its_volume_when_volumes_are_present() {
    let asks = |lines: Vec<String>| -> Vec<String> {
        joined(
            &lines
                .into_iter()
                .filter(|l| !l.starts_with("volume("))
                .collect::<Vec<_>>(),
        )
    };
    for vols in solid_sets() {
        let walk = asks(timeline(&vols, 1, true));
        let ahead = asks(timeline(&vols, 4, true));
        assert_eq!(ahead, walk, "the solid path moved a call");
    }
}

/// A sink that refuses the first member's `open`.
struct Refuses;

impl Sink for Refuses {
    type Out = Vec<u8>;
    fn open(&mut self, _m: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        Err(Error::caller(io::Error::other("refused")))
    }
}

/// READ-3: after the caller's error the solid path's walk goes no further
/// than the member it is on. Its queue is held to one item so the walk is
/// not already done when the caller refuses; even with the volumes present,
/// where it may ask ahead, it does not walk on to the set's end.
#[test]
fn the_solid_walk_stops_after_the_callers_error() {
    let small: Vec<Vec<u8>> = (0..40).map(|i| noise(300 + i, 220)).collect();
    let vols = written(&small, WriteMethod::Stored, true, Some(1500));
    assert!(vols.len() >= 5, "the set has volumes to walk on into");
    for present in [false, true] {
        rarkit::probe::set_solid_ahead(Some(true));
        rarkit::probe::set_solid_queue_depth(Some(1));
        let log = Log::default();
        let outcome = rarkit::extract(
            Asked {
                vols: vols.clone(),
                log: Arc::clone(&log),
            },
            &ReadOptions::default()
                .with_workers(Some(4))
                .with_sink_is_file(Some(true))
                .with_volumes_present(present),
            &mut Refuses,
            &mut (),
        );
        rarkit::probe::set_solid_queue_depth(None);
        rarkit::probe::set_solid_ahead(None);
        let err = outcome.expect_err("the caller refused");
        assert!(matches!(err.kind(), ErrorKind::Caller), "{err:?}");
        let asked = log.lock().expect("log").len();
        if present {
            assert!(
                asked < vols.len(),
                "the walk went on to every volume ({asked} of {})",
                vols.len()
            );
        } else {
            assert_eq!(asked, 1, "a volume was asked for after the refusal");
        }
    }
}

// ---------------------------------------------------------------------
// READ-5
// ---------------------------------------------------------------------

fn crc16(span: &[u8]) -> u16 {
    rarkit::checksum::crc32(span) as u16
}

/// One RAR 4 block: the common seven bytes (spec F 3.3.1) around `rest`.
fn r4_block(kind: u8, flags: u16, rest: &[u8]) -> Vec<u8> {
    let size = u16::try_from(7 + rest.len()).expect("small");
    let mut body = vec![kind];
    body.extend_from_slice(&flags.to_le_bytes());
    body.extend_from_slice(&size.to_le_bytes());
    body.extend_from_slice(rest);
    let mut out = crc16(&body).to_le_bytes().to_vec();
    out.extend_from_slice(&body);
    out
}

/// A RAR 4 archive of two RAR 3 (`0x33`) members that declare no bytes and
/// carry eight packed bytes each (spec F 3.3.5): unrar 7.23 tests it "All
/// OK".
fn empty_rar3_members() -> Vec<u8> {
    let packed = [0x80u8, 0, 0, 0, 0, 0, 0, 0];
    let mut out = b"Rar!\x1a\x07\x00".to_vec();
    out.extend(r4_block(0x73, 0, &[0; 6]));
    for name in [&b"empty1.dat"[..], b"empty2.dat"] {
        let mut rest = Vec::new();
        rest.extend_from_slice(&(packed.len() as u32).to_le_bytes());
        rest.extend_from_slice(&0u32.to_le_bytes()); // unpacked
        rest.push(3); // Unix
        rest.extend_from_slice(&0u32.to_le_bytes()); // CRC32 of nothing
        rest.extend_from_slice(&0u32.to_le_bytes()); // time
        rest.push(29);
        rest.push(0x33);
        rest.extend_from_slice(&(name.len() as u16).to_le_bytes());
        rest.extend_from_slice(&0o100644u32.to_le_bytes());
        rest.extend_from_slice(name);
        out.extend(r4_block(0x74, 0x8000, &rest));
        out.extend_from_slice(&packed);
    }
    out.extend(r4_block(0x7b, 0x4000, &[]));
    out
}

/// A parallel sink that keeps each member's verdict.
#[derive(Default)]
struct Verdicts(Mutex<Vec<(Vec<u8>, Option<bool>)>>);

impl ParallelSink for Verdicts {
    type Out = io::Sink;
    fn open(&self, _m: &MemberInfo<'_>) -> Result<Disposition<io::Sink>> {
        Ok(Disposition::Verify)
    }
    fn close(&self, m: &MemberInfo<'_>, _o: Option<io::Sink>, r: &MemberOutcome) -> Result<()> {
        self.0
            .lock()
            .expect("lock")
            .push((m.name.to_vec(), r.checksum_ok));
        Ok(())
    }
}

/// READ-5: the pool passes a member of zero bytes as the walk does.
#[test]
fn a_member_of_zero_bytes_passes_in_the_pool_as_on_the_walk() {
    let archive = empty_rar3_members();
    for width in [2usize, 4] {
        let sink = Verdicts::default();
        let report = rarkit::extract_parallel(
            vec![Arc::new(archive.clone()) as Arc<dyn RangeSource>],
            &ReadOptions::default(),
            &sink,
            width,
        )
        .expect("the archive tests OK, as unrar 7.23 tests it");
        assert_eq!(report.checksum_failures, 0);
        let verdicts = sink.0.into_inner().expect("lock");
        assert_eq!(
            verdicts,
            vec![
                (b"empty1.dat".to_vec(), Some(true)),
                (b"empty2.dat".to_vec(), Some(true))
            ]
        );
    }
}

// ---------------------------------------------------------------------
// READ-6
// ---------------------------------------------------------------------

type Closed = (
    Vec<u8>,
    bool,
    bool,
    Option<u64>,
    Option<Checksum>,
    std::ops::Range<u64>,
);

fn closed_of(m: &MemberInfo<'_>) -> Closed {
    (
        m.name.to_vec(),
        m.split_before,
        m.split_after,
        m.unpacked_size,
        m.checksum,
        m.data.clone(),
    )
}

#[derive(Default)]
struct Closes(Mutex<Vec<Closed>>);

impl Sink for Closes {
    type Out = io::Sink;
    fn open(&mut self, _m: &MemberInfo<'_>) -> Result<Disposition<io::Sink>> {
        Ok(Disposition::Write(io::sink()))
    }
    fn close(&mut self, m: &MemberInfo<'_>, _o: Option<io::Sink>, r: &MemberOutcome) -> Result<()> {
        assert_eq!(r.checksum_ok, Some(true));
        self.0.lock().expect("lock").push(closed_of(m));
        Ok(())
    }
}

impl ParallelSink for Closes {
    type Out = io::Sink;
    fn open(&self, _m: &MemberInfo<'_>) -> Result<Disposition<io::Sink>> {
        Ok(Disposition::Write(io::sink()))
    }
    fn close(&self, m: &MemberInfo<'_>, _o: Option<io::Sink>, r: &MemberOutcome) -> Result<()> {
        assert_eq!(r.checksum_ok, Some(true));
        self.0.lock().expect("lock").push(closed_of(m));
        Ok(())
    }
}

fn closes_walk(vols: &[Vec<u8>]) -> Vec<Closed> {
    let mut sink = Closes::default();
    rarkit::extract(
        sources(vols),
        &ReadOptions::default().with_workers(Some(1)),
        &mut sink,
        &mut (),
    )
    .expect("the set reads");
    sink.0.into_inner().expect("lock")
}

/// READ-6: `extract_parallel` closes a split member on its last fragment's
/// header and range, as the walk does.
#[test]
fn the_pool_closes_a_split_member_on_its_last_fragment() {
    let vols = written(
        &[noise(11, 6 << 20)],
        WriteMethod::Stored,
        false,
        Some(4 << 20),
    );
    assert!(vols.len() >= 2);
    let walk = closes_walk(&vols);
    assert!(
        walk[0].1 && !walk[0].2,
        "the walk closes on the last fragment"
    );
    let sink = Closes::default();
    rarkit::extract_parallel(sources(&vols), &ReadOptions::default(), &sink, 2)
        .expect("the set reads");
    assert_eq!(sink.0.into_inner().expect("lock"), walk);
}

/// READ-6: the solid path closes a split member on its last fragment's
/// header and range, as the walk does.
#[test]
fn the_solid_path_closes_a_split_member_on_its_last_fragment() {
    let bodies: Vec<Vec<u8>> = (0..6).map(|i| noise(40 + i, 900)).collect();
    for method in [
        WriteMethod::Stored,
        WriteMethod::Compressed {
            level: 3,
            dictionary: None,
        },
    ] {
        let vols = written(&bodies, method, true, Some(1200));
        let walk = closes_walk(&vols);
        assert!(walk.iter().any(|c| c.1), "a member is split");
        rarkit::probe::set_solid_ahead(Some(true));
        let mut sink = Closes::default();
        rarkit::extract(
            sources(&vols),
            &ReadOptions::default()
                .with_workers(Some(4))
                .with_sink_is_file(Some(true)),
            &mut sink,
            &mut (),
        )
        .expect("the set reads");
        rarkit::probe::set_solid_ahead(None);
        assert_eq!(sink.0.into_inner().expect("lock"), walk);
    }
}

// ---------------------------------------------------------------------
// 18 Nov item 9
// ---------------------------------------------------------------------

/// A source whose bytes up to `avail` have arrived; a read at or past it
/// waits until the rest arrives, and is logged.
struct Arriving {
    bytes: Vec<u8>,
    avail: u64,
    arrived: Mutex<bool>,
    wake: Condvar,
    log: Log,
}

impl RangeSource for Arriving {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.avail {
            push(&self.log, format!("read past the frontier at {offset}"));
            let mut arrived = self.arrived.lock().expect("lock");
            while !*arrived {
                arrived = self.wake.wait(arrived).expect("lock");
            }
        }
        let end = (offset + buf.len() as u64).min(self.available());
        if offset >= end {
            return Ok(0);
        }
        let n = (end - offset) as usize;
        buf[..n].copy_from_slice(&self.bytes[offset as usize..end as usize]);
        Ok(n)
    }
    fn available(&self) -> u64 {
        if *self.arrived.lock().expect("lock") {
            self.bytes.len() as u64
        } else {
            self.avail
        }
    }
    fn len(&self) -> Option<u64> {
        Some(self.bytes.len() as u64)
    }
}

/// Item 9: the first member, arrived whole, is opened and closed before
/// anything past it is read. The rest arrives after half a second whatever
/// happens, so a read that waited shows in the log ahead of the `open`.
#[test]
fn a_first_member_that_has_arrived_is_delivered_before_the_bytes_after_it() {
    for method in [
        WriteMethod::Stored,
        WriteMethod::Compressed {
            level: 3,
            dictionary: None,
        },
    ] {
        let archive = written(&[noise(1, 3000), noise(2, 2000)], method, false, None).remove(0);
        let first_end = Archive::open(Arc::new(archive.clone()), &ReadOptions::default())
            .expect("the archive lists")
            .members()
            .next()
            .expect("a member")
            .data
            .end;
        for width in [1usize, 4] {
            let log = Log::default();
            let src = Arc::new(Arriving {
                bytes: archive.clone(),
                avail: first_end,
                arrived: Mutex::new(false),
                wake: Condvar::new(),
                log: Arc::clone(&log),
            });
            let reading = {
                let src = Arc::clone(&src) as Arc<dyn RangeSource>;
                let log = Arc::clone(&log);
                std::thread::spawn(move || {
                    rarkit::extract(
                        vec![src],
                        &ReadOptions::default().with_workers(Some(width)),
                        &mut Timeline { log },
                        &mut (),
                    )
                    .map(|_| ())
                })
            };
            std::thread::sleep(Duration::from_millis(500));
            *src.arrived.lock().expect("lock") = true;
            src.wake.notify_all();
            reading
                .join()
                .expect("the read")
                .expect("the archive reads");
            let lines = log.lock().expect("log").clone();
            let opened = lines.iter().position(|l| l == "close(m00)");
            let waited = lines.iter().position(|l| l.starts_with("read past"));
            assert!(
                opened.is_some() && opened < waited,
                "the first member waited for the bytes after it: {lines:?}"
            );
        }
    }
}

// ---------------------------------------------------------------------
// 18 Nov item 12
// ---------------------------------------------------------------------

/// Logs `released` and `volume_done`, and refuses the `refuse`-th
/// `released`.
struct Releases {
    log: Vec<(bool, u32, u64)>,
    count: usize,
    refuse: usize,
}

impl Progress for Releases {
    fn released(&mut self, volume: u32, offset: u64) -> Result<()> {
        self.log.push((false, volume, offset));
        self.count += 1;
        if self.count == self.refuse {
            return Err(Error::caller(io::Error::other("refused")));
        }
        Ok(())
    }
    fn volume_done(&mut self, volume: u32) -> Result<()> {
        self.log.push((true, volume, 0));
        Ok(())
    }
}

struct Writes;

impl Sink for Writes {
    type Out = io::Sink;
    fn open(&mut self, _m: &MemberInfo<'_>) -> Result<Disposition<io::Sink>> {
        Ok(Disposition::Write(io::sink()))
    }
}

/// Item 12: nothing is reported of a volume after its `volume_done` (spec F
/// 3.7.3: a boundary's `released` is followed by `volume_done`), and every
/// `released` that fails ends the run as the caller's error.
#[test]
fn nothing_is_released_after_volume_done_and_no_refusal_is_dropped() {
    let bodies = [noise(1, 3000), noise(2, 70_000), noise(3, 2000)];
    let sets = [
        written(&bodies, WriteMethod::Stored, false, Some(20_000)),
        written(
            &bodies,
            WriteMethod::Compressed {
                level: 3,
                dictionary: None,
            },
            false,
            None,
        ),
    ];
    for vols in &sets {
        for width in [1usize, 4] {
            let opts = ReadOptions::default().with_workers(Some(width));
            let mut all = Releases {
                log: Vec::new(),
                count: 0,
                refuse: 0,
            };
            rarkit::extract(sources(vols), &opts, &mut Writes, &mut all).expect("the set reads");
            let mut done = Vec::new();
            for &(is_done, volume, offset) in &all.log {
                if is_done {
                    done.push(volume);
                } else {
                    assert!(
                        !done.contains(&volume),
                        "released({volume}, {offset}) after its volume_done: {:?}",
                        all.log
                    );
                }
            }
            for refuse in 1..=all.count {
                let mut refusing = Releases {
                    log: Vec::new(),
                    count: 0,
                    refuse,
                };
                let outcome = rarkit::extract(sources(vols), &opts, &mut Writes, &mut refusing);
                let err = outcome.expect_err("a refused released ends the run");
                assert!(matches!(err.kind(), ErrorKind::Caller), "{err:?}");
            }
        }
    }
}
