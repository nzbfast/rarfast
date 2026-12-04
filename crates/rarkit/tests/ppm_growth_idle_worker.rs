//! SPEC-API 8.4.1 item 8 (g): what an IDLE worker keeps for a later member
//! is dropped on demand when a grower is short of room ("dropped first, on
//! demand"). A worker is idle in the ledger's eyes whenever it decodes no
//! member, and that includes the time it spends writing a member the WALK
//! decodes (a piped member). Two faults of 19 Nov 2026 are pinned here:
//!
//! - DEC-1: an idle worker that kept a 256 MiB model took a piped member
//!   and stopped answering the grower's ask while it waited for the
//!   walk's chunks; the walk, closing the piped member, waited on the
//!   grower before it ended the pipe. Three threads waited on each other
//!   for ever under `MemoryPolicy::default()` at a width of 2.
//! - DEC-3: the walk, taking a worker's answer, wrote back the holdings
//!   the worker reported when it answered, over what the worker had told
//!   the ledger since (it had dropped its model on a grower's ask). The
//!   ledger then counted a model nobody held, and nobody could be asked
//!   to drop.
//!
//! The archives are put together from members of `specs/vectors-I/growth/`
//! (each member of a non-solid RAR 3 archive is decoded alone), and every
//! read is bounded: a pool that hangs is cancelled and fails the test.

#![cfg(all(feature = "parallel", feature = "test-support"))]

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use rarkit::{
    extract, extract_parallel, Disposition, MemberInfo, MemberOutcome, MemoryPolicy, ParallelSink,
    RangeSource, ReadOptions, Sink,
};

const MIB: u64 = 1 << 20;

/// How long a read may take before it is called a hang. The reads here
/// take milliseconds.
const PATIENCE: Duration = Duration::from_secs(20);

/// The probes are process-wide, so the tests here run one at a time.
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

// ------------------------------------------------------------ RAR 3 blocks

const MARK: &[u8] = b"Rar!\x1a\x07\x00";
const FILE: u8 = 0x74;
/// A file header's offsets past the block start (spec F, the RAR 1.5 to 4
/// file header): packed size, unpacked size, file CRC32, method, name
/// length, name.
const PACKED: usize = 7;
const UNPACKED: usize = 11;
const CRC: usize = 16;
const METHOD: usize = 25;
const NAME_LEN: usize = 26;
const NAME: usize = 32;
/// The member continues the solid stream before it (`LHD_SOLID`).
const SOLID: u16 = 0x10;

fn u16_at(b: &[u8], p: usize) -> usize {
    u16::from_le_bytes([b[p], b[p + 1]]) as usize
}

fn u32_at(b: &[u8], p: usize) -> usize {
    u32::from_le_bytes(b[p..p + 4].try_into().expect("four bytes")) as usize
}

/// One RAR 3 archive cut into its parts: what precedes the first file
/// block, each file block's header and packed data, and what follows.
struct Parts {
    head: Vec<u8>,
    files: Vec<(Vec<u8>, Vec<u8>)>,
    tail: Vec<u8>,
}

fn parts(src: &[u8]) -> Parts {
    assert!(src.starts_with(MARK), "a RAR 4 marker");
    let mut p = MARK.len();
    let mut head = None;
    let mut files = Vec::new();
    while p + 7 <= src.len() {
        let (kind, flags, size) = (src[p + 2], u16_at(src, p + 3), u16_at(src, p + 5));
        if kind == FILE {
            head.get_or_insert(p);
            let packed = u32_at(src, p + PACKED);
            files.push((
                src[p..p + size].to_vec(),
                src[p + size..p + size + packed].to_vec(),
            ));
            p += size + packed;
        } else if head.is_some() {
            break;
        } else {
            p += size
                + if flags & 0x8000 != 0 {
                    u32_at(src, p + 7)
                } else {
                    0
                };
        }
    }
    Parts {
        head: src[..head.expect("a file block")].to_vec(),
        files,
        tail: src[p..].to_vec(),
    }
}

/// `header` with its CRC16 written again.
fn sealed(mut header: Vec<u8>) -> Vec<u8> {
    let crc = (crc32fast::hash(&header[2..]) & 0xffff) as u16;
    header[0..2].copy_from_slice(&crc.to_le_bytes());
    header
}

/// A file header like `template` for `name` and `data` packed as `packed`.
fn renamed(template: &[u8], name: &str) -> Vec<u8> {
    let mut header = template.to_vec();
    assert_eq!(u16_at(&header, NAME_LEN), name.len(), "same-length names");
    header[NAME..NAME + name.len()].copy_from_slice(name.as_bytes());
    sealed(header)
}

/// A STORED member `name` holding `data`, its header after `template`'s,
/// with the solid flag set: a member a non-solid archive's walk decodes
/// itself and pipes to a worker to write (spec F 3.6.2: the flag is the
/// member's, and the archive's own solid flag is clear).
fn stored_solid(template: &[u8], name: &str, data: &[u8]) -> Vec<u8> {
    let mut header = renamed(template, name);
    let flags = u16_at(&header, 3) as u16 | SOLID;
    header[3..5].copy_from_slice(&flags.to_le_bytes());
    header[PACKED..PACKED + 4].copy_from_slice(&(data.len() as u32).to_le_bytes());
    header[UNPACKED..UNPACKED + 4].copy_from_slice(&(data.len() as u32).to_le_bytes());
    header[CRC..CRC + 4].copy_from_slice(&crc32fast::hash(data).to_le_bytes());
    header[METHOD] = 0x30;
    sealed(header)
}

/// `data`, a member's packed bytes opening with a PPM START block whose
/// model is 1 MiB, opening with one of 256 MiB instead. The member's text
/// is a few KiB, far below either model's size, so its model never fills
/// and the bytes it decodes are the same; only its first START's `S` (the
/// price item 8 (b)'s peek reads) changes.
fn first_start_at_256(mut data: Vec<u8>) -> Vec<u8> {
    assert_eq!(data[0] & 0xa0, 0xa0, "a PPM START block first");
    assert_eq!(data[1], 0, "a 1 MiB model");
    data[1] = 255;
    data
}

/// Three members, under a ledger at a width of 2:
///
/// - `m0.bin`, a text model of 256 MiB from its first START, which its
///   worker keeps after it ends (it did not grow);
/// - `m1.bin`, an LZ block and then a START at 256 MiB, which grows by the
///   whole model past its price and finds the room short while the first
///   worker keeps m0's model;
/// - `m2.bin`, a stored member of `piped` bytes the walk decodes and pipes
///   to the first free worker, which is m0's.
fn idle_keeper_then_pipe(piped: usize) -> Vec<u8> {
    let g2 = parts(&growth("g2-start-to-256-x4.rar"));
    let g3 = parts(&growth("g3-lz-then-ppm-256-x4.rar"));
    let (m0_head, m0_data) = &g2.files[0];
    let (m1_head, m1_data) = &g3.files[0];
    let text: Vec<u8> = (0..piped as u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    let mut out = g2.head.clone();
    out.extend_from_slice(&renamed(m0_head, "m0.bin"));
    out.extend_from_slice(&first_start_at_256(m0_data.clone()));
    out.extend_from_slice(&renamed(m1_head, "m1.bin"));
    out.extend_from_slice(m1_data);
    out.extend_from_slice(&stored_solid(m0_head, "m2.bin", &text));
    out.extend_from_slice(&text);
    out.extend_from_slice(&g2.tail);
    out
}

// ------------------------------------------------------------ a sink

/// A member's writer: it keeps the bytes and asks the gate before each
/// write.
struct Out {
    name: String,
    data: Vec<u8>,
    gate: Arc<Gate>,
}

type Gate = dyn Fn(&str) + Send + Sync;

impl Write for Out {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        (self.gate)(&self.name);
        self.data.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Came {
    name: String,
    data: Vec<u8>,
    checksum_ok: Option<bool>,
}

struct Keep {
    came: Mutex<Vec<Came>>,
    gate: Arc<Gate>,
}

impl Keep {
    fn gated(gate: impl Fn(&str) + Send + Sync + 'static) -> Keep {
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

    fn came(&self) -> Vec<Came> {
        let mut came = self.came.lock().expect("lock").clone();
        came.sort_by(|a, b| a.name.cmp(&b.name));
        came
    }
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

fn source(bytes: &[u8]) -> Vec<Arc<dyn RangeSource>> {
    vec![Arc::new(bytes.to_vec())]
}

/// `extract` at a width of one: the bytes every wide read must give.
fn at_one(bytes: &[u8], policy: MemoryPolicy) -> Vec<Came> {
    let mut keep = Keep::gated(|_| {});
    extract(
        source(bytes),
        &ReadOptions::default()
            .with_memory(policy)
            .with_workers(Some(1)),
        &mut keep,
        &mut (),
    )
    .expect("width one");
    keep.came()
}

/// What a bounded wide read gave.
struct Bounded {
    /// The read did not end within [`PATIENCE`] and was cancelled.
    hung: bool,
    result: Option<rarkit::Result<rarkit::ExtractReport>>,
    came: Vec<Came>,
}

/// `extract_parallel` of `bytes` at `width` under `policy`, every member on
/// a worker of its own and a member of any size worth a pipe, each write
/// through `gate`. Bounded: past [`PATIENCE`] the read is cancelled and
/// given another [`PATIENCE`] to unwind.
fn bounded(
    bytes: Vec<u8>,
    policy: MemoryPolicy,
    width: usize,
    gate: impl Fn(&str) + Send + Sync + 'static,
) -> Bounded {
    let cancel = Arc::new(AtomicBool::new(false));
    let keep = Arc::new(Keep::gated(gate));
    let options = ReadOptions::default()
        .with_memory(policy)
        .with_cancel(Some(Arc::clone(&cancel)));
    let (tx, rx) = mpsc::channel();
    let reader = {
        let keep = Arc::clone(&keep);
        std::thread::spawn(move || {
            // The dials are the calling thread's.
            rarkit::probe::set_offload_floor(Some(0));
            rarkit::probe::set_small_batch(Some((0, 0)));
            let result = extract_parallel(source(&bytes), &options, &*keep, width);
            let _ = tx.send(result);
        })
    };
    let (hung, result) = match rx.recv_timeout(PATIENCE) {
        Ok(result) => (false, Some(result)),
        Err(_) => {
            cancel.store(true, Ordering::Relaxed);
            (true, rx.recv_timeout(PATIENCE).ok())
        }
    };
    if result.is_some() {
        reader.join().expect("join");
    }
    Bounded {
        hung,
        result,
        came: keep.came(),
    }
}

/// Wait, at most `most`, for `ready`. Answers whether it came.
fn waited_for(most: Duration, ready: impl Fn() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < most {
        if ready() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    false
}

/// Wait, at most `most`, for a grower to be waiting on an idle worker to
/// drop what it keeps. Answers whether one was.
fn a_grower_waits(most: Duration) -> bool {
    waited_for(most, || rarkit::probe::drops_awaited() > 0)
}

/// DEC-1 (19 Nov 2026): under `MemoryPolicy::default()` at a width of 2,
/// m0's worker keeps its 256 MiB model and is then given m2 to write while
/// the walk decodes it. m1 grows and asks that worker to drop its model;
/// the worker must still answer while it writes m2, and the walk must end
/// m2's pipe before it waits on m1. All three members OK, the bytes of a
/// width of one, and no hang.
///
/// The gate makes the fault's order certain, in two holds. m1's first
/// write, its LZ block's bytes, comes before its START, and is held until
/// the pipe worker has begun writing m2, so m1's growth, and the ask it
/// makes, cannot come before the pipe (on a slow host it did, the idle
/// worker answered at once, and the case was not the fault's). The pipe
/// worker's first write is then held until the grower is seen waiting, so
/// the ask lands while the worker is in the pipe.
#[test]
fn an_idle_worker_writing_a_piped_member_still_drops_on_demand() {
    let _one = one_at_a_time();
    let bytes = idle_keeper_then_pipe(1 << 20);
    let policy = MemoryPolicy::default();
    assert_eq!(policy.working_limit, 512 * MIB);
    let truth = at_one(&bytes, policy);
    assert_eq!(truth.len(), 3);
    assert!(
        truth.iter().all(|c| c.checksum_ok == Some(true)),
        "{truth:?}"
    );
    let saw = Arc::new(AtomicBool::new(false));
    let read = {
        let saw = Arc::clone(&saw);
        let piped = AtomicBool::new(false);
        let m1_once = AtomicBool::new(false);
        let once = AtomicBool::new(false);
        bounded(bytes, policy, 2, move |name| {
            if name == "m1.bin" && !m1_once.swap(true, Ordering::SeqCst) {
                waited_for(Duration::from_secs(5), || piped.load(Ordering::SeqCst));
            }
            if name == "m2.bin" && !once.swap(true, Ordering::SeqCst) {
                piped.store(true, Ordering::SeqCst);
                saw.store(a_grower_waits(Duration::from_secs(5)), Ordering::Relaxed);
            }
        })
    };
    assert!(
        !read.hung,
        "the pool hung: {:?}",
        read.result.map(|r| r.err())
    );
    assert!(
        saw.load(Ordering::Relaxed),
        "m1 never asked the idle worker to drop while m2 was piped: the case is not the fault's"
    );
    // The peak is not held here: the walk decodes the run ahead of m2
    // outside the ledger, which `a_solid_run_after_a_kept_model_keeps_the_limit`
    // pins and which is not yet met.
    read.result.expect("ended").expect("all OK");
    assert_eq!(read.came, truth);
}

/// The same read many times without the gate's hold, the walk and the
/// workers in whatever order the host gives them: never a hang.
#[test]
fn the_idle_keeper_and_pipe_case_never_hangs_ungated() {
    let _one = one_at_a_time();
    let bytes = idle_keeper_then_pipe(1 << 20);
    let policy = MemoryPolicy::default();
    let truth = at_one(&bytes, policy);
    let rounds: usize = std::env::var("RARKIT_TEST_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20);
    for round in 0..rounds {
        let read = bounded(bytes.clone(), policy, 2, |_| {});
        assert!(!read.hung, "round {round}: the pool hung");
        read.result.expect("ended").expect("all OK");
        assert_eq!(read.came, truth, "round {round}");
    }
}

/// NOT YET MET (found 19 Nov 2026 beside DEC-1): m0's worker
/// keeps its 256 MiB model, and m1, a stored member flagged solid in a
/// non-solid archive, is decoded by the walk with the run ahead of it,
/// m0's 256 MiB model again, outside the ledger. SPEC-API 8.4.1 item 8 (g)
/// step 1 prices a member of a solid run as in (a) and admits it only when
/// nothing else is in flight; nothing asks the idle worker to drop what it
/// keeps first, and the meter's peak passes the 512 MiB limit (521 MiB
/// measured, every time, with no growth taken).
#[test]
#[ignore = "not yet met: the walk's solid run is not priced under the ledger"]
fn a_solid_run_after_a_kept_model_keeps_the_limit() {
    let _one = one_at_a_time();
    let g2 = parts(&growth("g2-start-to-256-x4.rar"));
    let (m0_head, m0_data) = &g2.files[0];
    let text: Vec<u8> = (0..(1u32 << 20))
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    let mut bytes = g2.head.clone();
    bytes.extend_from_slice(&renamed(m0_head, "m0.bin"));
    bytes.extend_from_slice(&first_start_at_256(m0_data.clone()));
    bytes.extend_from_slice(&stored_solid(m0_head, "m1.bin", &text));
    bytes.extend_from_slice(&text);
    bytes.extend_from_slice(&g2.tail);
    let policy = MemoryPolicy::default();
    let truth = at_one(&bytes, policy);
    let read = bounded(bytes, policy, 2, |_| {});
    assert!(!read.hung);
    let report = read.result.expect("ended").expect("all OK");
    assert_eq!(read.came, truth);
    assert!(
        report.peak_working_memory <= policy.working_limit,
        "peak {} MiB",
        report.peak_working_memory >> 20
    );
}
