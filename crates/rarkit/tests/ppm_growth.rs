//! SPEC-API 8.4.1 item 8: a RAR 3 member's text model in a pool, under
//! every policy, by the second conforming rule, (g): preemption. Each test
//! reads an
//! archive of `specs/vectors-I/growth/` (its archives and `MANIFEST.tsv`)
//! by `extract` at a width of one and by `extract_parallel` at a width of 2
//! and at the pool's default, and holds the bytes and outcome of every
//! member equal across the three and the meter's peak at or under the
//! limit.
//!
//! The vectors' members are a few KiB, far below the size a member must
//! have to be given a worker, so every wide read here sets the offload
//! floor to zero and small member batches off (`rarkit::probe`): each
//! member then goes to a worker of its own, which is what the pool's
//! pricing is about. The probes read are process-wide, so the tests take
//! one lock between them.

#![cfg(all(feature = "parallel", feature = "test-support"))]

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use rarkit::{
    extract, extract_parallel, Disposition, ErrorKind, MemberInfo, MemberOutcome, MemoryPolicy,
    ParallelSink, RangeSource, ReadOptions, Resource, Sink,
};

const MIB: u64 = 1 << 20;

/// How long a test's gate waits for the pool before it gives up: a pool
/// that hangs fails the test here instead of hanging it.
const PATIENCE: Duration = Duration::from_secs(30);

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn one_at_a_time() -> MutexGuard<'static, ()> {
    ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner())
}

fn growth(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../../specs/vectors-I/growth/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// Every member of `archive` in `MANIFEST.tsv`: its name, size and CRC32.
fn manifest(archive: &str) -> Vec<(String, usize, u32)> {
    let path = format!(
        "{}/../../specs/vectors-I/growth/MANIFEST.tsv",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let stem = archive.trim_end_matches(".rar");
    text.lines()
        .skip(1)
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .filter(|fields| fields[0] == stem)
        .map(|fields| {
            (
                fields[1].to_owned(),
                fields[3].parse().expect("size"),
                u32::from_str_radix(fields[4], 16).expect("crc32"),
            )
        })
        .collect()
}

/// One member as it closed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Came {
    name: String,
    data: Vec<u8>,
    checksum_ok: Option<bool>,
}

/// A member's writer: it keeps the bytes and asks the sink's gate before
/// each write, with the member's name and the offset the write is at.
struct Out {
    name: String,
    data: Vec<u8>,
    gate: Arc<Gate>,
}

type Gate = dyn Fn(&str, usize) -> std::io::Result<()> + Send + Sync;

impl Write for Out {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        (self.gate)(&self.name, self.data.len())?;
        self.data.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Keeps every member's bytes, each write through `gate`.
struct Keep {
    came: Mutex<Vec<Came>>,
    gate: Arc<Gate>,
}

impl Keep {
    fn open() -> Keep {
        Keep::gated(|_, _| Ok(()))
    }

    fn gated(gate: impl Fn(&str, usize) -> std::io::Result<()> + Send + Sync + 'static) -> Keep {
        Keep {
            came: Mutex::new(Vec::new()),
            gate: Arc::new(gate),
        }
    }

    fn writer(&self, member: &MemberInfo<'_>) -> Out {
        Out {
            name: member.name_lossy().into_owned(),
            data: Vec::new(),
            gate: Arc::clone(&self.gate),
        }
    }

    fn closed(&self, member: &MemberInfo<'_>, out: Option<Out>, outcome: &MemberOutcome) {
        self.came.lock().expect("lock").push(Came {
            name: member.name_lossy().into_owned(),
            data: out.map(|out| out.data).unwrap_or_default(),
            checksum_ok: outcome.checksum_ok,
        });
    }

    /// The members by their number (`m0.bin`, `m1.bin`, ...).
    fn came(self) -> Vec<Came> {
        let mut came = self.came.into_inner().expect("lock");
        came.sort_by_key(|member| number(&member.name));
        came
    }
}

fn number(name: &str) -> usize {
    name.trim_start_matches('m')
        .trim_end_matches(".bin")
        .parse()
        .expect("mN.bin")
}

impl Sink for Keep {
    type Out = Out;

    fn open(&mut self, member: &MemberInfo<'_>) -> rarkit::Result<Disposition<Out>> {
        Ok(Disposition::Write(self.writer(member)))
    }

    fn close(
        &mut self,
        member: &MemberInfo<'_>,
        out: Option<Out>,
        outcome: &MemberOutcome,
    ) -> rarkit::Result<()> {
        self.closed(member, out, outcome);
        Ok(())
    }
}

impl ParallelSink for Keep {
    type Out = Out;

    fn open(&self, member: &MemberInfo<'_>) -> rarkit::Result<Disposition<Out>> {
        Ok(Disposition::Write(self.writer(member)))
    }

    fn close(
        &self,
        member: &MemberInfo<'_>,
        out: Option<Out>,
        outcome: &MemberOutcome,
    ) -> rarkit::Result<()> {
        self.closed(member, out, outcome);
        Ok(())
    }
}

/// What one read gave.
struct Read {
    label: String,
    came: Vec<Came>,
    error: Option<rarkit::Error>,
    peak: u64,
    /// The most members decoded at once (`rarkit::probe::peak_members`).
    breadth: usize,
}

fn source(bytes: &[u8]) -> Vec<Arc<dyn RangeSource>> {
    vec![Arc::new(bytes.to_vec())]
}

fn options(policy: MemoryPolicy) -> ReadOptions {
    ReadOptions::default().with_memory(policy)
}

fn outcome(label: String, came: Vec<Came>, result: rarkit::Result<rarkit::ExtractReport>) -> Read {
    let breadth = rarkit::probe::peak_members();
    match result {
        Ok(report) => Read {
            label,
            came,
            error: None,
            peak: report.peak_working_memory,
            breadth,
        },
        Err(error) => Read {
            label,
            came,
            error: Some(error),
            peak: 0,
            breadth,
        },
    }
}

/// `extract` at a width of one.
fn at_one(bytes: &[u8], policy: MemoryPolicy) -> Read {
    rarkit::probe::reset_peak_members();
    let mut keep = Keep::open();
    let result = extract(
        source(bytes),
        &options(policy).with_workers(Some(1)),
        &mut keep,
        &mut (),
    );
    outcome("extract, width 1".to_owned(), keep.came(), result)
}

/// `extract_parallel` at `width`, every member on a worker of its own.
fn wide(bytes: &[u8], options: &ReadOptions, keep: Keep, width: usize) -> Read {
    rarkit::probe::reset_peak_members();
    rarkit::probe::set_offload_floor(Some(0));
    rarkit::probe::set_small_batch(Some((0, 0)));
    let result = extract_parallel(source(bytes), options, &keep, width);
    rarkit::probe::set_offload_floor(None);
    rarkit::probe::set_small_batch(None);
    outcome(
        format!("extract_parallel, width {width}"),
        keep.came(),
        result,
    )
}

/// `extract_parallel` at a width the test STATES (`ReadOptions::workers`)
/// with the member team named uncapped (`0`, which leaves the decode
/// width), every member on a worker of its own: the members in flight may
/// reach `width` on any host. Unstated, the read's width is the caller's
/// pool (`rayon::current_num_threads`, four on a 4 vCPU runner), and on
/// x86-64 the default team holds members priced below the floor to half
/// the hardware threads (SPEC-API 4.4), two on that runner:
/// both are the engine's defaults, and neither is the width item 8's tests
/// are stated at.
fn stated(bytes: &[u8], options: &ReadOptions, keep: Keep, width: usize) -> Read {
    rarkit::probe::set_small_team(Some(0));
    let read = wide(
        bytes,
        &options.clone().with_workers(Some(width)),
        keep,
        width,
    );
    rarkit::probe::set_small_team(None);
    read
}

/// The pool's default width.
fn default_width() -> usize {
    std::thread::available_parallelism().map_or(4, |n| n.get())
}

/// The three reads every test makes: width 1, 2 and the pool's default.
fn three_reads(bytes: &[u8], policy: MemoryPolicy) -> Vec<Read> {
    vec![
        at_one(bytes, policy),
        wide(bytes, &options(policy), Keep::open(), 2),
        wide(bytes, &options(policy), Keep::open(), default_width()),
    ]
}

/// Every member OK with its manifest's size and CRC32, the same at every
/// width, and the meter's peak at or under `limit`.
fn all_ok(archive: &str, reads: &[Read], limit: u64) {
    let want = manifest(archive);
    for read in reads {
        let case = format!("{archive}, {}", read.label);
        assert!(read.error.is_none(), "{case}: {:?}", read.error);
        assert_eq!(read.came.len(), want.len(), "{case}");
        for (got, (name, size, crc)) in read.came.iter().zip(&want) {
            assert_eq!(&got.name, name, "{case}");
            assert_eq!(got.checksum_ok, Some(true), "{case}: {name}");
            assert_eq!(got.data.len(), *size, "{case}: {name}");
            assert_eq!(crc32fast::hash(&got.data), *crc, "{case}: {name}");
        }
        assert!(
            read.peak <= limit,
            "{case}: peak {} over the limit {limit}",
            read.peak
        );
    }
}

/// `g1-two-starts-x8.rar`, each member a START at 1 MiB then one at 2 MiB,
/// under `from_limit(384 MiB)` and under `MemoryPolicy::default()`: all OK,
/// and at a width of 2 or more at least two members in flight at once,
/// since this implementation peeks (item 8 (b)).
#[test]
fn g1_two_starts_are_all_ok_with_members_in_flight_together() {
    let _one = one_at_a_time();
    let archive = growth("g1-two-starts-x8.rar");
    for policy in [MemoryPolicy::from_limit(384 * MIB), MemoryPolicy::default()] {
        let reads = three_reads(&archive, policy);
        all_ok("g1-two-starts-x8.rar", &reads, policy.working_limit);
        for read in &reads[1..] {
            assert!(
                read.breadth >= 2,
                "{} under {} MiB: {} member(s) at once",
                read.label,
                policy.working_limit / MIB,
                read.breadth
            );
        }
    }
}

/// `g2-start-to-256-x4.rar`, each member a START at 1 MiB then one at 256
/// MiB, under `from_limit(384 MiB)`: all OK with several members in flight,
/// their growths taken one at a time (two growers at once do not fit), and
/// no member preempted twice.
#[test]
fn g2_growths_to_256_mib_are_taken_one_at_a_time() {
    let _one = one_at_a_time();
    let archive = growth("g2-start-to-256-x4.rar");
    let policy = MemoryPolicy::from_limit(384 * MIB);
    rarkit::probe::reset_growth();
    let one = at_one(&archive, policy);
    // A read of one member at a time has no pool and no ledger.
    assert_eq!(rarkit::probe::growths(), 0);
    for width in [2, default_width()] {
        rarkit::probe::reset_growth();
        let read = wide(&archive, &options(policy), Keep::open(), width);
        assert!(read.breadth >= 2, "{}: {}", read.label, read.breadth);
        assert!(rarkit::probe::growths() >= 1, "{}", read.label);
        assert!(!rarkit::probe::preempted_twice(), "{}", read.label);
        all_ok("g2-start-to-256-x4.rar", &[read], policy.working_limit);
    }
    all_ok("g2-start-to-256-x4.rar", &[one], policy.working_limit);
}

/// Under `from_limit(200 MiB)` a START at 256 MiB fails spec I 4.2's check
/// from the member's own figures: the call fails with `LimitExceeded {
/// TextModel }` met at m0.bin's second START, the same `needed` and
/// `limit` at every width, and `Error::member()` naming m0.bin. The error
/// ends the operation with no `close`, so no member is closed at any
/// width. `g2` peeks; `g3` opens with an LZ block, so it is priced at the
/// floor; both fail alike.
#[test]
fn a_start_over_the_limit_fails_the_same_at_every_width() {
    let _one = one_at_a_time();
    for archive in ["g2-start-to-256-x4.rar", "g3-lz-then-ppm-256-x4.rar"] {
        let truth = at_one(&growth(archive), MemoryPolicy::from_limit(384 * MIB));
        let reads = three_reads(&growth(archive), MemoryPolicy::from_limit(200 * MIB));
        let mut needs = Vec::new();
        for read in &reads {
            let case = format!("{archive}, {}", read.label);
            let error = read
                .error
                .as_ref()
                .unwrap_or_else(|| panic!("{case}: no error"));
            match error.kind() {
                ErrorKind::LimitExceeded {
                    resource: Resource::TextModel,
                    needed,
                    limit,
                } => {
                    assert_eq!(*limit, 200 * MIB, "{case}");
                    needs.push(*needed);
                }
                other => panic!("{case}: {other:?}"),
            }
            assert_eq!(
                error.member().map(String::from_utf8_lossy).as_deref(),
                Some("m0.bin"),
                "{case}: {error:?}"
            );
            assert!(read.came.is_empty(), "{case}: a member closed");
            for got in &read.came {
                let whole = &truth.came[number(&got.name)].data;
                assert_ne!(got.checksum_ok, Some(true), "{case}: {}", got.name);
                assert!(got.data.len() <= 800, "{case}: {}", got.name);
                assert_eq!(got.data, whole[..got.data.len()], "{case}: {}", got.name);
            }
        }
        assert!(
            needs.windows(2).all(|w| w[0] == w[1]),
            "{archive}: {needs:?}"
        );
    }
}

/// `g3-lz-then-ppm-256-x4.rar` opens each member with an LZ block, so no
/// first START is known. Under item 8 (g) such a member is admitted at an
/// `S0` of 0 (step 1: its model start is a growth like any other), so
/// under `from_limit(384 MiB)` at a width of 2 or more at least two are in
/// flight at once; two growths to 256 MiB cannot both fit, so the second
/// grower meets the shortfall, and no member is preempted twice. All OK
/// at every width, the peak at or under 384 MiB. (Under the reserve rule
/// one is in flight at a time: the count is the rule's, SPEC-API 8.4.1
/// item 8's g3 test.)
///
/// "Twice" is within ONE operation: the growth probe is reset before
/// each pooled read and read after it. Reset once over both, a member
/// preempted once at width 2 and once again at the default width read as
/// preempted twice, which a loaded machine met (3 of 30 under 40 spinning
/// loads).
#[test]
fn g3_members_opening_with_lz_are_all_ok() {
    let _one = one_at_a_time();
    let archive = growth("g3-lz-then-ppm-256-x4.rar");
    let policy = MemoryPolicy::from_limit(384 * MIB);
    let mut reads = vec![at_one(&archive, policy)];
    for width in [2, default_width()] {
        rarkit::probe::reset_growth();
        let read = wide(&archive, &options(policy), Keep::open(), width);
        assert!(read.breadth >= 2, "{}: {}", read.label, read.breadth);
        assert!(!rarkit::probe::preempted_twice(), "{}", read.label);
        reads.push(read);
    }
    all_ok("g3-lz-then-ppm-256-x4.rar", &reads, policy.working_limit);
}

/// `g4-mixed-x6.rar`, the kinds mixed, under `from_limit(384 MiB)`: all OK.
#[test]
fn g4_mixed_members_are_all_ok() {
    let _one = one_at_a_time();
    let archive = growth("g4-mixed-x6.rar");
    let policy = MemoryPolicy::from_limit(384 * MIB);
    let reads = three_reads(&archive, policy);
    all_ok("g4-mixed-x6.rar", &reads, policy.working_limit);
}

/// THE DEFAULT POLICY: `g2` under `MemoryPolicy::default()`, a
/// `working_limit` of 512 MiB, at a width of 4: all OK and the meter's peak
/// at or under 512 MiB. Four 256 MiB models at once, which a member priced
/// at its window alone allows, hold over 1 GiB.
#[test]
fn g2_under_the_default_policy_at_width_4_keeps_the_limit() {
    let _one = one_at_a_time();
    let archive = growth("g2-start-to-256-x4.rar");
    let policy = MemoryPolicy::default();
    assert_eq!(policy.working_limit, 512 * MIB);
    let one = at_one(&archive, policy);
    let four = wide(&archive, &options(policy), Keep::open(), 4);
    // And with the engine's own floor and batches, as a caller runs it.
    rarkit::probe::reset_peak_members();
    let keep = Keep::open();
    let result = extract_parallel(source(&archive), &options(policy), &keep, 4);
    let plain = outcome(
        "extract_parallel, width 4, own dials".to_owned(),
        keep.came(),
        result,
    );
    all_ok(
        "g2-start-to-256-x4.rar",
        &[one, four, plain],
        policy.working_limit,
    );
}

/// Where the floor of item 8 (a) already lets the whole width run, here
/// two members of g2 under 2 GiB, no member is peeked: all OK, and no
/// growth is ever asked, since no member is priced below the floor.
#[test]
fn no_member_is_peeked_where_the_floor_lets_the_whole_width_run() {
    let _one = one_at_a_time();
    let archive = growth("g2-start-to-256-x4.rar");
    let policy = MemoryPolicy::from_limit(2048 * MIB);
    rarkit::probe::reset_growth();
    let read = wide(&archive, &options(policy), Keep::open(), 2);
    assert_eq!(rarkit::probe::growths(), 0, "{}", read.label);
    all_ok("g2-start-to-256-x4.rar", &[read], policy.working_limit);
}

/// `g5-ppm25-x64.rar`, sixty-four members each one START at 25 MiB that
/// never grows, under `from_limit(300 MiB)`: all OK, the same at every
/// width, the peak at or under the limit, and at a width of 2 or more at
/// least two members in flight at once (under the reserve rule two fit;
/// under preemption more do, up to the width).
#[test]
fn g5_members_that_never_grow_run_two_at_once_under_300_mib() {
    let _one = one_at_a_time();
    let archive = growth("g5-ppm25-x64.rar");
    let policy = MemoryPolicy::from_limit(300 * MIB);
    let reads = three_reads(&archive, policy);
    all_ok("g5-ppm25-x64.rar", &reads, policy.working_limit);
    for read in &reads[1..] {
        assert!(read.breadth >= 2, "{}: {}", read.label, read.breadth);
    }
}

/// Under item 8 (g), preemption, `g5` under `from_limit(300 MiB)` holds no
/// room idle: a member is priced at its window, its first START and 84
/// KiB, so at the pool's default width more than the two the reserve rule
/// lets run at once (SPEC-API 8.4.1 item 8, "What it gives back").
#[test]
fn g5_under_preemption_runs_more_than_two_at_once() {
    let _one = one_at_a_time();
    let archive = growth("g5-ppm25-x64.rar");
    let policy = MemoryPolicy::from_limit(300 * MIB);
    let width = default_width().max(4);
    let read = stated(&archive, &options(policy), Keep::open(), width);
    assert!(read.breadth > 2, "{}: {}", read.label, read.breadth);
    all_ok("g5-ppm25-x64.rar", &[read], policy.working_limit);
}

/// `g6-grower-in-ppm25-x16.rar`, sixteen 25 MiB members of which m3.bin
/// grows to 256 MiB, under `from_limit(300 MiB)` at a width of at least 6:
/// all OK with the bytes of a width of one, m3.bin the one grower.
#[test]
fn g6_one_grower_among_members_that_never_grow_is_all_ok() {
    let _one = one_at_a_time();
    let archive = growth("g6-grower-in-ppm25-x16.rar");
    let policy = MemoryPolicy::from_limit(300 * MIB);
    rarkit::probe::reset_growth();
    let one = at_one(&archive, policy);
    let wide = wide(
        &archive,
        &options(policy),
        Keep::open(),
        default_width().max(6),
    );
    assert!(rarkit::probe::grew(3), "{}", wide.label);
    assert!(!rarkit::probe::preempted_twice(), "{}", wide.label);
    all_ok(
        "g6-grower-in-ppm25-x16.rar",
        &[one, wide],
        policy.working_limit,
    );
}

/// Whether m1.bin has grown: the ledger says so, or it has written past its
/// first 800 bytes, which it does only after its growth (its second START
/// is at byte 800).
struct M1Held(AtomicBool);

impl M1Held {
    fn new() -> Arc<M1Held> {
        Arc::new(M1Held(AtomicBool::new(false)))
    }

    /// Note a write of `name` at `at`.
    fn saw(&self, name: &str, at: usize) {
        if name == "m1.bin" && at >= 800 {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    fn held(&self) -> bool {
        self.0.load(Ordering::SeqCst) || rarkit::probe::grew(1)
    }
}

/// Run `read` on a thread of its own and wait for it at most twice
/// [`PATIENCE`]: a pool that hangs fails the test instead of hanging it.
fn in_time(read: impl FnOnce() -> Read + Send + 'static) -> Read {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(read());
    });
    rx.recv_timeout(PATIENCE * 2)
        .expect("the call hung: a member waits for ever")
}

/// Wait until `ready`, for at most [`PATIENCE`]; whether it came.
fn wait_for(ready: impl Fn() -> bool) -> bool {
    let start = Instant::now();
    while !ready() {
        if start.elapsed() > PATIENCE {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    true
}

/// THE ORDER OF HOLDING: `g2` under `from_limit(384 MiB)` at a width of 2
/// or more, with a sink that holds m0.bin's first write until m1.bin has
/// grown, then lets it go. m1.bin's growth returns to the ledger when its
/// decode ends, or it is preempted, while m0.bin's close is still owed;
/// m0.bin then grows, and the call ends all OK. A pool that kept a growth
/// until its member CLOSED would hang here, m1.bin closing only after
/// m0.bin.
#[test]
fn a_growth_returns_when_its_decode_ends_not_when_it_closes() {
    let _one = one_at_a_time();
    let archive = growth("g2-start-to-256-x4.rar");
    let policy = MemoryPolicy::from_limit(384 * MIB);
    for width in [2, default_width()] {
        let late = Arc::new(AtomicBool::new(false));
        let m1 = M1Held::new();
        let keep = {
            let late = Arc::clone(&late);
            Keep::gated(move |name, at| {
                m1.saw(name, at);
                if name == "m0.bin" && at == 0 && !wait_for(|| m1.held()) {
                    late.store(true, Ordering::SeqCst);
                }
                Ok(())
            })
        };
        let archive = archive.clone();
        let read = in_time(move || wide(&archive, &options(policy), keep, width));
        assert!(
            !late.load(Ordering::SeqCst),
            "width {width}: m1.bin never grew"
        );
        all_ok("g2-start-to-256-x4.rar", &[read], policy.working_limit);
    }
}

/// A GROWER THAT FAILS: the same gate, and a sink that refuses a write of
/// m1.bin once m1.bin has grown (its write past byte 800). m1.bin fails
/// with the sink's error, its growth returns to the ledger, and m0.bin
/// grows and is OK.
#[test]
fn a_grower_that_fails_gives_its_growth_back() {
    let _one = one_at_a_time();
    let archive = growth("g2-start-to-256-x4.rar");
    let truth = manifest("g2-start-to-256-x4.rar");
    let policy = MemoryPolicy::from_limit(384 * MIB);
    let late = Arc::new(AtomicBool::new(false));
    let m1 = M1Held::new();
    let keep = {
        let late = Arc::clone(&late);
        Keep::gated(move |name, at| {
            m1.saw(name, at);
            if name == "m0.bin" && at == 0 && !wait_for(|| m1.held()) {
                late.store(true, Ordering::SeqCst);
            }
            if name == "m1.bin" && at >= 800 {
                return Err(std::io::Error::other("refused after its growth"));
            }
            Ok(())
        })
    };
    let read = in_time(move || wide(&archive, &options(policy), keep, 2));
    assert!(!late.load(Ordering::SeqCst), "m1.bin never grew");
    let error = read.error.expect("m1.bin's refusal ends the call");
    assert_eq!(
        error.member().map(String::from_utf8_lossy).as_deref(),
        Some("m1.bin"),
        "{error:?}"
    );
    let m0 = &read.came[0];
    assert_eq!(m0.name, "m0.bin");
    assert_eq!(m0.checksum_ok, Some(true));
    assert_eq!(m0.data.len(), truth[0].1);
    assert_eq!(crc32fast::hash(&m0.data), truth[0].2);
    assert_eq!(rarkit::probe::growers_waiting(), 0);
    assert_eq!(rarkit::probe::parked_now(), 0);
}

/// A WAITER CANCELLED: m1.bin has grown and its sink holds its next
/// write; m0.bin grows and waits; the operation is cancelled. The call
/// returns `Cancelled` without hanging, and after it the meter's current
/// figure is back where it was before the call.
#[test]
fn a_waiting_grower_wakes_on_cancel() {
    let _one = one_at_a_time();
    let archive = growth("g2-start-to-256-x4.rar");
    let policy = MemoryPolicy::from_limit(384 * MIB);
    let cancel = Arc::new(AtomicBool::new(false));
    let keep = {
        let cancel = Arc::clone(&cancel);
        Keep::gated(move |name, at| {
            if name == "m0.bin" && at == 0 {
                wait_for(|| rarkit::probe::grew(1));
            }
            if name == "m1.bin" && at > 0 {
                // m1.bin has grown: hold its write until m0.bin
                // waits for it, then cancel, then let the write go.
                wait_for(|| rarkit::probe::growers_waiting() > 0);
                cancel.store(true, Ordering::SeqCst);
            }
            Ok(())
        })
    };
    let mut opts = options(policy);
    opts.cancel = Some(Arc::clone(&cancel));
    let before = rarkit::memory::current();
    let read = in_time(move || wide(&archive, &opts, keep, 2));
    let error = read.error.expect("cancelled");
    assert!(matches!(error.kind(), ErrorKind::Cancelled), "{error:?}");
    assert_eq!(rarkit::probe::growers_waiting(), 0);
    assert_eq!(rarkit::probe::parked_now(), 0);
    assert_eq!(rarkit::memory::current(), before);
}

/// The gate the `g6` tests share: m4.bin to m8.bin are held at their first
/// write until m3.bin has reached its second START (it has grown, or waits
/// to), and m3.bin's own first write waits until all five are held there,
/// so each has handed its writer bytes before it can be preempted.
struct G6Gate(std::sync::atomic::AtomicUsize);

impl G6Gate {
    fn new() -> Arc<G6Gate> {
        Arc::new(G6Gate(std::sync::atomic::AtomicUsize::new(0)))
    }

    fn hold(&self, name: &str, at: usize) {
        if at != 0 {
            return;
        }
        if matches!(name, "m4.bin" | "m5.bin" | "m6.bin" | "m7.bin" | "m8.bin") {
            self.0.fetch_add(1, Ordering::SeqCst);
            wait_for(m3_reached_its_second_start);
        } else if name == "m3.bin" {
            wait_for(|| self.0.load(Ordering::SeqCst) >= 5);
        }
    }
}

fn m3_reached_its_second_start() -> bool {
    rarkit::probe::grew(3) || rarkit::probe::growers_waiting() > 0
}

/// The width the `g6` tests run at: at least 6, stated ([`stated`]).
fn g6_width() -> usize {
    default_width().max(6)
}

/// A FORCED PREEMPTION (item 8 (g)): `g6` under `from_limit(300 MiB)` at a
/// width of at least 6, m4.bin to m8.bin held at their first write until
/// m3.bin has reached its second START. m3.bin's growth to 256 MiB does
/// not fit beside them: at least one is preempted and none twice, every
/// member's writer is handed each of its bytes once and in order (its
/// bytes equal a width of one's), all OK, and the meter's peak at or under
/// 300 MiB.
#[test]
fn g6_a_growth_preempts_the_younger_members_once_each() {
    let _one = one_at_a_time();
    let archive = growth("g6-grower-in-ppm25-x16.rar");
    let policy = MemoryPolicy::from_limit(300 * MIB);
    let one = at_one(&archive, policy);
    rarkit::probe::reset_growth();
    let gate = G6Gate::new();
    let keep = Keep::gated(move |name, at| {
        gate.hold(name, at);
        Ok(())
    });
    let width = g6_width();
    let read = in_time(move || stated(&archive, &options(policy), keep, width));
    assert!(rarkit::probe::grew(3), "m3.bin never grew");
    assert!(rarkit::probe::preemptions() >= 1, "no member was preempted");
    assert!(!rarkit::probe::preempted_twice());
    assert_eq!(rarkit::probe::returns(), rarkit::probe::preemptions());
    assert_eq!(rarkit::probe::parked_now(), 0);
    all_ok(
        "g6-grower-in-ppm25-x16.rar",
        &[one, read],
        policy.working_limit,
    );
}

/// A GROWER THAT FAILS AFTER IT PREEMPTED: the same, with a writer that
/// refuses m3.bin's writes after its growth. m3.bin fails with the
/// writer's error and ends the call; no member is preempted twice, none
/// is left parked, and every member that closed holds a correct beginning
/// of its bytes (the preempted ones returned).
#[test]
fn g6_a_grower_that_fails_after_it_preempted() {
    let _one = one_at_a_time();
    let archive = growth("g6-grower-in-ppm25-x16.rar");
    let policy = MemoryPolicy::from_limit(300 * MIB);
    let truth = at_one(&archive, policy);
    rarkit::probe::reset_growth();
    let gate = G6Gate::new();
    let keep = Keep::gated(move |name, at| {
        gate.hold(name, at);
        if name == "m3.bin" && rarkit::probe::grew(3) {
            return Err(std::io::Error::other("refused after its growth"));
        }
        Ok(())
    });
    let width = g6_width();
    let read = in_time(move || stated(&archive, &options(policy), keep, width));
    let error = read.error.expect("m3.bin's refusal ends the call");
    assert_eq!(
        error.member().map(String::from_utf8_lossy).as_deref(),
        Some("m3.bin"),
        "{error:?}"
    );
    assert!(!rarkit::probe::preempted_twice());
    assert_eq!(rarkit::probe::parked_now(), 0);
    assert_eq!(rarkit::probe::growers_waiting(), 0);
    for got in &read.came {
        let whole = &truth.came[number(&got.name)].data;
        assert!(got.data.len() <= whole.len(), "{}", got.name);
        assert_eq!(got.data, whole[..got.data.len()], "{}", got.name);
    }
}

/// CANCELLED WHILE PARKED: the same gate, m3.bin held after its growth,
/// and the operation cancelled once a member is parked. The call returns
/// `Cancelled` without hanging, no parked member decodes again, and the
/// meter's current figure is back where it was before the call.
#[test]
fn g6_cancelled_while_a_member_is_parked() {
    let _one = one_at_a_time();
    let archive = growth("g6-grower-in-ppm25-x16.rar");
    let policy = MemoryPolicy::from_limit(300 * MIB);
    rarkit::probe::reset_growth();
    let cancel = Arc::new(AtomicBool::new(false));
    let keep = {
        let cancel = Arc::clone(&cancel);
        let gate = G6Gate::new();
        Keep::gated(move |name, at| {
            gate.hold(name, at);
            if name == "m3.bin" && rarkit::probe::grew(3) {
                // m3.bin stays in flight, priced below the floor, so no
                // parked member can return before the cancel.
                wait_for(|| cancel.load(Ordering::SeqCst));
            }
            Ok(())
        })
    };
    let watcher = {
        let cancel = Arc::clone(&cancel);
        std::thread::spawn(move || {
            wait_for(|| rarkit::probe::parked_now() > 0);
            cancel.store(true, Ordering::SeqCst);
        })
    };
    let mut opts = options(policy);
    opts.cancel = Some(Arc::clone(&cancel));
    let before = rarkit::memory::current();
    let width = g6_width();
    let read = in_time(move || stated(&archive, &opts, keep, width));
    watcher.join().expect("watcher");
    let error = read.error.expect("cancelled");
    assert!(matches!(error.kind(), ErrorKind::Cancelled), "{error:?}");
    assert!(rarkit::probe::preemptions() >= 1, "no member was parked");
    assert_eq!(rarkit::probe::returns(), 0, "a parked member decoded again");
    assert_eq!(rarkit::probe::parked_now(), 0);
    assert_eq!(rarkit::memory::current(), before);
}

/// CANCELLED WHILE DECODING AGAIN: the same gate at a width of exactly 6,
/// so that the youngest member in flight when m3.bin grows is m8.bin, held
/// in its first write: preempted after that write, it returns with bytes
/// kept. It is held at the start of its silent stretch, and the operation
/// cancelled there. The call returns `Cancelled`, and no writer was handed
/// a byte past its kept count: every member's bytes are a correct
/// beginning of its own.
#[test]
fn g6_cancelled_while_a_returned_member_is_silent() {
    let _one = one_at_a_time();
    let archive = growth("g6-grower-in-ppm25-x16.rar");
    let policy = MemoryPolicy::from_limit(300 * MIB);
    let truth = at_one(&archive, policy);
    rarkit::probe::reset_growth();
    rarkit::probe::set_hold_silent(true);
    let cancel = Arc::new(AtomicBool::new(false));
    let gate = G6Gate::new();
    let keep = Keep::gated(move |name, at| {
        gate.hold(name, at);
        Ok(())
    });
    let watcher = {
        let cancel = Arc::clone(&cancel);
        std::thread::spawn(move || {
            let silent = wait_for(|| rarkit::probe::silent_now() > 0);
            cancel.store(true, Ordering::SeqCst);
            silent
        })
    };
    let mut opts = options(policy);
    opts.cancel = Some(Arc::clone(&cancel));
    let before = rarkit::memory::current();
    let width = 6;
    let read = in_time(move || stated(&archive, &opts, keep, width));
    rarkit::probe::set_hold_silent(false);
    assert!(
        watcher.join().expect("watcher"),
        "no member returned to a silent stretch"
    );
    let error = read.error.expect("cancelled");
    assert!(matches!(error.kind(), ErrorKind::Cancelled), "{error:?}");
    assert_eq!(rarkit::probe::silent_now(), 0);
    for got in &read.came {
        let whole = &truth.came[number(&got.name)].data;
        assert!(got.data.len() <= whole.len(), "{}", got.name);
        assert_eq!(got.data, whole[..got.data.len()], "{}", got.name);
    }
    assert_eq!(rarkit::memory::current(), before);
}

/// Small member batches under the ledger: a batch's members decode one
/// after another on one worker under the batch's one price, each named to
/// the ledger as it begins. `g2` under 384 MiB, `g5` under 300 MiB and `g6`
/// under 300 MiB with batches of four on: all OK, the bytes of a width of
/// one, no member preempted twice, the peak at or under the limit.
#[test]
fn batches_under_the_ledger_keep_the_limit() {
    let _one = one_at_a_time();
    for (name, limit) in [
        ("g2-start-to-256-x4.rar", 384),
        ("g5-ppm25-x64.rar", 300),
        ("g6-grower-in-ppm25-x16.rar", 300),
    ] {
        let archive = growth(name);
        let policy = MemoryPolicy::from_limit(limit * MIB);
        let one = at_one(&archive, policy);
        rarkit::probe::reset_growth();
        rarkit::probe::reset_peak_members();
        rarkit::probe::reset_peak_batch();
        // The engine's own offload floor: these members are below it, so
        // batchable, and the ledger sends every one to the pool.
        rarkit::probe::set_offload_floor(None);
        rarkit::probe::set_small_batch(Some((4, 1 << 20)));
        let keep = Keep::open();
        let result = extract_parallel(source(&archive), &options(policy), &keep, g6_width());
        rarkit::probe::set_offload_floor(None);
        rarkit::probe::set_small_batch(None);
        let read = outcome(
            "extract_parallel, batches of four".to_owned(),
            keep.came(),
            result,
        );
        assert!(!rarkit::probe::preempted_twice(), "{name}");
        assert!(
            rarkit::probe::peak_batch().0 >= 2,
            "{name}: no batch of two was sent"
        );
        all_ok(name, &[one, read], policy.working_limit);
    }
}
