//! `rev5::repair` under a small ceiling set directly on `repair_limit`
//! (API 8.2; the review of 11 Nov 2026, item 7).
//!
//! Before its rebuild, a repair checks every data volume there against
//! the set's table and every recovery payload against its header. Those
//! checks read whole files through a read buffer each, and the buffers
//! were 1 MiB whatever the ceiling: a repair under `repair_limit = 64 KiB`
//! of a four-byte volume allocated 1,048,576 bytes and reported a peak of
//! 16. The buffers are now bounded by the ceiling and counted in the
//! peak.
//!
//! The repair's documentation promised that the whole plan is costed
//! before any source is read; the checks used to come first. What is
//! known before a read (the volumes the caller marked missing, and the
//! rows offered) is now costed and refused with no source touched, and
//! the documentation now says exactly that. Damage found by the
//! checks is costed after them; SPEC-API 9 item 4 says "before it reads
//! a payload", and that is where this wording differs from the spec.
//!
//! One `#[test]` in this binary: the allocator below counts every thread,
//! so nothing else may run beside it.
//!
//! Width and memory: volumes of 4 bytes and of 100,000 bytes, one worker.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use rarkit::rev5::{self, RepairSet, RevInfo, RevOptions};
use rarkit::{ErrorKind, MemoryPolicy, RangeSource, RecoveryFailure, Resource};

static COUNTING: AtomicBool = AtomicBool::new(false);
static LARGEST: AtomicUsize = AtomicUsize::new(0);

struct Largest;

#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Largest {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            LARGEST.fetch_max(layout.size(), Ordering::Relaxed);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            LARGEST.fetch_max(layout.size(), Ordering::Relaxed);
        }
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            LARGEST.fetch_max(size, Ordering::Relaxed);
        }
        unsafe { System.realloc(ptr, layout, size) }
    }
}

#[global_allocator]
static ALLOCATOR: Largest = Largest;

/// The largest single allocation `body` makes, on any thread.
fn largest<T>(body: impl FnOnce() -> T) -> (T, usize) {
    LARGEST.store(0, Ordering::SeqCst);
    COUNTING.store(true, Ordering::SeqCst);
    let value = body();
    COUNTING.store(false, Ordering::SeqCst);
    (value, LARGEST.load(Ordering::SeqCst))
}

/// A source that counts the reads made of it.
struct Counted {
    bytes: Vec<u8>,
    reads: Arc<AtomicU64>,
}

impl RangeSource for Counted {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.bytes.as_slice().read_at(offset, buf)
    }
    fn available(&self) -> u64 {
        self.bytes.len() as u64
    }
    fn len(&self) -> Option<u64> {
        Some(self.bytes.len() as u64)
    }
}

fn small(repair_limit: u64) -> MemoryPolicy {
    MemoryPolicy {
        repair_limit,
        ..MemoryPolicy::from_limit(65_536)
    }
}

fn rev_for(volumes: &[Vec<u8>], count: u32) -> Vec<Vec<u8>> {
    let data: Vec<Arc<dyn RangeSource>> = volumes
        .iter()
        .map(|v| Arc::new(v.clone()) as Arc<dyn RangeSource>)
        .collect();
    let mut rev: Vec<Vec<u8>> = Vec::new();
    rev5::create(
        &data,
        count,
        &RevOptions {
            memory: MemoryPolicy::default(),
        },
        &mut rev,
    )
    .unwrap();
    rev
}

/// Repair with the volumes `gone` missing, every source's reads counted,
/// and the largest allocation of the repair itself.
fn repair_counted(
    volumes: &[Vec<u8>],
    rev: &[Vec<u8>],
    gone: &[usize],
    policy: &MemoryPolicy,
    reads: &Arc<AtomicU64>,
) -> (rarkit::Result<rev5::RepairReport>, usize) {
    let infos: Vec<RevInfo> = rev
        .iter()
        .map(|r| rev5::inspect(&r.as_slice()).unwrap())
        .collect();
    let counted = |bytes: &Vec<u8>| -> Arc<dyn RangeSource> {
        Arc::new(Counted {
            bytes: bytes.clone(),
            reads: reads.clone(),
        })
    };
    let set = RepairSet {
        data: volumes
            .iter()
            .enumerate()
            .map(|(j, v)| (!gone.contains(&j)).then(|| counted(v)))
            .collect(),
        recovery: infos
            .iter()
            .zip(rev)
            .map(|(i, r)| (i, counted(r)))
            .collect(),
    };
    let mut sink =
        |_| -> rarkit::Result<Box<dyn std::io::Write + Send>> { Ok(Box::new(std::io::sink())) };
    largest(|| rev5::repair(&set, policy, &mut sink, &mut ()))
}

#[test]
fn verification_keeps_a_small_repair_limit_and_the_plan_is_costed_before_a_read() {
    // The reviewer's case: a four-byte volume under 64 KiB.
    let volumes = vec![b"ABCD".to_vec(), b"wxyz".to_vec()];
    let rev = rev_for(&volumes, 1);
    let reads = Arc::new(AtomicU64::new(0));
    let (report, most) = repair_counted(&volumes, &rev, &[0], &small(65_536), &reads);
    let report = report.unwrap();
    assert_eq!(report.rebuilt, vec![0]);
    assert!(most <= 65_536, "an allocation of {most} under 64 KiB");

    // Volumes larger than one verification read: the reads fill the
    // ceiling and no more, and the peak reported counts them.
    let volumes: Vec<Vec<u8>> = (0..3u64)
        .map(|i| rarkit_testdata::scramble(0x11b7_0000 + i, 100_000))
        .collect();
    let rev = rev_for(&volumes, 1);
    let (report, most) = repair_counted(&volumes, &rev, &[1], &small(65_536), &reads);
    let report = report.unwrap();
    assert_eq!(report.rebuilt, vec![1]);
    assert!(most <= 65_536, "an allocation of {most} under 64 KiB");
    assert!(
        report.peak_working_memory >= most as u64 && report.peak_working_memory <= 65_536,
        "peak {} against a largest allocation of {most}",
        report.peak_working_memory
    );

    // A plan the volumes marked missing already put over the ceiling is
    // refused with no source read: 2 * 1 + 2 stripes of the 8 KiB floor
    // do not fit 16 KiB.
    reads.store(0, Ordering::SeqCst);
    let error = repair_counted(&volumes, &rev, &[1], &small(16_384), &reads)
        .0
        .unwrap_err();
    assert!(
        matches!(
            error.kind(),
            ErrorKind::LimitExceeded {
                resource: Resource::RepairWork,
                ..
            }
        ),
        "{:?}",
        error.kind()
    );
    assert_eq!(reads.load(Ordering::SeqCst), 0, "a source was read first");

    // More volumes marked missing than rows offered: refused unread.
    let error = repair_counted(&volumes, &rev, &[0, 1], &MemoryPolicy::default(), &reads)
        .0
        .unwrap_err();
    assert!(
        matches!(
            error.kind(),
            ErrorKind::Recovery(RecoveryFailure::TooManyMissing {
                missing: 2,
                available: 1
            })
        ),
        "{:?}",
        error.kind()
    );
    assert_eq!(reads.load(Ordering::SeqCst), 0, "a source was read first");
}
