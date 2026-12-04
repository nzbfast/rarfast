//! A RAR 5 inline repair's working memory against `repair_limit` (API 5.6:
//! "same limit" as `rev5::repair`; spec L 3.8).
//!
//! The release review of 1 Dec 2026 found a HEALTHY volume repaired with
//! a fixed 1 MiB copy buffer whatever the limit said, and a report whose
//! peak was zero because only a rebuild raised it. The copy block, the
//! hashing scratch and the scan's window are now sized inside the limit,
//! and the report's peak is the most the call held at once.
//!
//! What the call allocates is measured here, not only what it reports: a
//! counting allocator keeps the live bytes of THIS thread, and every case
//! runs with one worker so the repair stays on it.
//!
//! Width and memory: one stored member of 20,000 bytes, one worker.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use rarkit::memory::MemoryPolicy;
use rarkit::{
    ErrorKind, FilterPolicy, HostOs, MemberSpec, Payload, ReadOptions, Resource, WriteFormat,
    WriteMethod, WriteOptions, Writer,
};

struct Counting;

thread_local! {
    static LIVE: Cell<u64> = const { Cell::new(0) };
    static HIGH: Cell<u64> = const { Cell::new(0) };
}

fn charge(bytes: u64) {
    let _ = LIVE.try_with(|live| {
        let now = live.get() + bytes;
        live.set(now);
        let _ = HIGH.try_with(|high| high.set(high.get().max(now)));
    });
}

fn release(bytes: u64) {
    let _ = LIVE.try_with(|live| live.set(live.get().saturating_sub(bytes)));
}

// SAFETY: every call is forwarded to `System` unchanged; the counters are
// thread-local cells that never allocate.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        charge(layout.size() as u64);
        // SAFETY: the caller's layout, forwarded.
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        charge(layout.size() as u64);
        // SAFETY: the caller's layout, forwarded.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        release(layout.size() as u64);
        // SAFETY: the caller's pointer and layout, forwarded.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // Both blocks are live while the bytes move.
        charge(new_size as u64);
        release(layout.size() as u64);
        // SAFETY: the caller's pointer, layout and size, forwarded.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// Bookkeeping the repair holds that no limit is meant to size: the
/// judged groups, the damaged list, an error's context. Far below one
/// copy block.
const SLACK: u64 = 4 << 10;

const MEMBER: usize = 20_000;

fn data() -> Vec<u8> {
    rarkit_testdata::scramble(0x20_000, MEMBER)
}

/// One stored member of 20,000 bytes with a 10% record, RAR 5.
fn archive() -> Vec<u8> {
    let data = data();
    let mut writer = Writer::new(WriteOptions {
        format: WriteFormat::Rar5,
        method: WriteMethod::Stored,
        filters: FilterPolicy::Off,
        host_os: HostOs::Unix,
        recovery_percent: Some(10),
        workers: Some(1),
        ..WriteOptions::default()
    })
    .expect("options");
    writer
        .add(MemberSpec {
            name: b"data.bin",
            payload: Payload::Bytes(&data),
            mtime: None,
            attributes: 0o100644,
            host_os: HostOs::Unix,
            is_directory: false,
        })
        .expect("add");
    let mut out = Vec::new();
    writer.finish_into(&mut out).expect("finish");
    out
}

fn options(repair_limit: u64) -> ReadOptions {
    ReadOptions::default().with_memory(MemoryPolicy {
        repair_limit,
        max_workers: 1,
        ..MemoryPolicy::from_limit(64 << 20)
    })
}

/// Repair `file` under `limit`: the answer, the output, and the most the
/// call held at once beyond what was live before it (the output is
/// reserved first, so its growth is not the call's).
fn repair(file: &[u8], limit: u64) -> (rarkit::Result<rarkit::rev5::RepairReport>, Vec<u8>, u64) {
    let opts = options(limit);
    let src = file.to_vec();
    let mut out = Vec::with_capacity(file.len() + 1);
    let before = LIVE.with(Cell::get);
    HIGH.with(|high| high.set(before));
    let answer = rarkit::recovery::repair_inline(&src, &opts, &mut out);
    let held = HIGH.with(Cell::get) - before;
    (answer, out, held)
}

/// The record's first data slice, a byte in the member, damaged.
fn damaged(whole: &[u8]) -> Vec<u8> {
    let mut file = whole.to_vec();
    file[200] ^= 0x5a;
    file
}

#[test]
fn a_healthy_repair_reports_its_copy_block_and_holds_within_the_limit() {
    let whole = archive();
    for limit in [u64::MAX, 2 << 20, 1 << 20, 256 << 10, 64 << 10] {
        let (answer, out, held) = repair(&whole, limit);
        let report = answer.unwrap_or_else(|e| panic!("limit {limit}: {e}"));
        assert_eq!(
            out, whole,
            "limit {limit}: the volume is not copied as it was"
        );
        assert!(report.rebuilt.is_empty() && report.failed.is_empty());
        // The copy block is the volume, which is under every limit here,
        // so the peak is at least the volume.
        assert!(
            report.peak_working_memory >= whole.len() as u64,
            "limit {limit}: peak {} below the copy block of {}",
            report.peak_working_memory,
            whole.len()
        );
        assert!(report.peak_working_memory <= limit, "limit {limit}");
        assert!(
            held <= report.peak_working_memory + SLACK,
            "limit {limit}: held {held}, reported {}",
            report.peak_working_memory
        );
        assert!(
            held <= limit.saturating_add(SLACK),
            "limit {limit}: held {held}"
        );
    }
}

/// Below the volume's length the copy block shrinks to what the limit
/// leaves, and the volume still comes out whole; at a limit below the
/// scan's least window the call is refused, never run past it.
#[test]
fn a_healthy_repair_under_a_small_limit_is_honoured_or_refused() {
    let whole = archive();
    for limit in [16 << 10, 8 << 10, 4 << 10, 1 << 10, 64, 1] {
        let (answer, out, held) = repair(&whole, limit);
        match answer {
            Ok(report) => {
                assert_eq!(out, whole, "limit {limit}");
                assert!(report.peak_working_memory <= limit, "limit {limit}");
                assert!(held <= limit + SLACK, "limit {limit}: held {held}");
            }
            Err(error) => match error.kind() {
                ErrorKind::LimitExceeded {
                    resource: Resource::RepairWork,
                    needed,
                    limit: said,
                } => {
                    assert_eq!(*said, limit);
                    assert!(*needed > limit, "limit {limit}: needed {needed}");
                    assert!(out.is_empty(), "limit {limit}: a refusal wrote bytes");
                    assert!(held <= limit + SLACK, "limit {limit}: held {held}");
                }
                other => panic!("limit {limit}: {other:?}"),
            },
        }
    }
    // A limit of one byte holds no table, and is refused.
    assert!(repair(&whole, 1).0.is_err());
}

#[test]
fn a_damaged_repair_reports_and_holds_within_the_limit() {
    let whole = archive();
    let file = damaged(&whole);
    for limit in [u64::MAX, 1 << 20, 256 << 10] {
        let (answer, out, held) = repair(&file, limit);
        let report = answer.unwrap_or_else(|e| panic!("limit {limit}: {e}"));
        assert_eq!(report.rebuilt, vec![0], "limit {limit}");
        assert_eq!(out, whole, "limit {limit}: not mended");
        assert!(report.peak_working_memory >= whole.len() as u64);
        assert!(report.peak_working_memory <= limit, "limit {limit}");
        assert!(
            held <= report.peak_working_memory + SLACK,
            "limit {limit}: held {held}"
        );
    }
}
