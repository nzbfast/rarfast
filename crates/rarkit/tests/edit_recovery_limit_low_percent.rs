//! An edit's RAR 5 recovery record at 100 percent and under is held to
//! the limit the archive was opened under (bug sweep of 19 Nov 2026,
//! EDIT-2).
//!
//! A rewrite keeps a copy of its output for the RAR 5 record while the
//! copy fits the limit, and encodes from it. The encode holds its rows,
//! a staged shard and the data area beside the copy, and that was counted
//! only above 100 percent: at 100 and under a copy of 4 MiB was admitted
//! under a named 5 MiB limit and the edit peaked near 13 MiB of heap,
//! while the process counters reported the copy alone. Now the encode is
//! counted at every percentage, and an edit that cannot fit is built as
//! the bytes pass or refused before a byte is written.
//!
//! The counting allocator is this binary's own, which is why the test
//! lives in a file of its own.
//!
//! Width and memory: a pool of [`POOL`] threads; a 4 MiB stored archive
//! opened under named limits of 5 and 9 MiB.

#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use rarkit::{
    edit, Archive, ErrorKind, HostOs, MemberSpec, MemoryPolicy, Payload, RangeSource, ReadOptions,
    Resource, WriteFormat, WriteMethod, WriteOptions, Writer,
};

const POOL: usize = 2;
const MIB: u64 = 1 << 20;
/// The member's bytes.
const PAYLOAD: usize = 4 << 20;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

struct Counting;

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        PEAK.fetch_max(live, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if new_size >= layout.size() {
            let grow = new_size - layout.size();
            let live = LIVE.fetch_add(grow, Ordering::Relaxed) + grow;
            PEAK.fetch_max(live, Ordering::Relaxed);
        } else {
            LIVE.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
        }
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

static ONE_COUNT: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The heap `work` added at its highest, over what was live when it began.
fn peak_of<T>(work: impl FnOnce() -> T) -> (T, u64) {
    let before = LIVE.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    let out = work();
    (
        out,
        PEAK.load(Ordering::Relaxed).saturating_sub(before) as u64,
    )
}

fn bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            (state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
        })
        .collect()
}

fn archive() -> Vec<u8> {
    let data = bytes(PAYLOAD, 19);
    let mut writer = Writer::new(WriteOptions {
        format: WriteFormat::Rar5,
        method: WriteMethod::Stored,
        filters: rarkit::FilterPolicy::Off,
        host_os: HostOs::Unix,
        ..WriteOptions::default()
    })
    .expect("options");
    writer
        .add(MemberSpec {
            name: b"big.bin",
            payload: Payload::Bytes(&data),
            mtime: None,
            attributes: 0,
            host_os: HostOs::Unix,
            is_directory: false,
        })
        .expect("add");
    let mut out = Vec::new();
    writer.finish_into(&mut out).expect("finish");
    out
}

#[derive(Default)]
struct Discard;

impl Write for Discard {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn open_named(source: &Arc<dyn RangeSource>, limit: u64) -> Archive {
    let mut options = ReadOptions::default();
    options.memory = MemoryPolicy {
        working_limit: limit,
        limit_named: true,
        ..MemoryPolicy::default()
    };
    Archive::open(source.clone(), &options).expect("open under a named limit")
}

/// Every percentage, under a 5 MiB and a 9 MiB named limit: the edit
/// either fits, its heap within the limit and an allowance for the copy
/// buffer and the reader, or is refused over working memory.
#[test]
fn an_edits_record_at_or_under_100_percent_keeps_the_named_limit() {
    let _one = ONE_COUNT.lock().unwrap_or_else(|e| e.into_inner());
    let source: Arc<dyn RangeSource> = Arc::new(archive());
    rayon::ThreadPoolBuilder::new()
        .num_threads(POOL)
        .build()
        .expect("a pool")
        .install(|| {
            for limit in [5 * MIB, 9 * MIB] {
                let src = open_named(&source, limit);
                for percent in [5u32, 50, 100, 101] {
                    let (outcome, peak) =
                        peak_of(|| edit::set_recovery(&src, Some(percent), Discard));
                    match outcome {
                        Ok(_) => assert!(
                            peak <= limit + limit / 4,
                            "set_recovery({percent}) under a named {limit} byte limit \
                             held {peak} bytes of heap"
                        ),
                        Err(e) => assert!(
                            matches!(
                                e.kind(),
                                ErrorKind::LimitExceeded {
                                    resource: Resource::WorkingMemory,
                                    ..
                                }
                            ),
                            "set_recovery({percent}) under {limit}: {e}"
                        ),
                    }
                }
            }
        });
}

/// Admission is monotone in the limit: what a lower limit admits, a
/// higher one admits too, and the record is the same bytes whichever way
/// it was built.
#[test]
fn the_record_is_the_same_held_or_streamed() {
    let _one = ONE_COUNT.lock().unwrap_or_else(|e| e.into_inner());
    let source: Arc<dyn RangeSource> = Arc::new(archive());
    for percent in [5u32, 50, 100] {
        let mut roomy = Vec::new();
        edit::set_recovery(&open_named(&source, 256 * MIB), Some(percent), &mut roomy)
            .expect("within a roomy limit");
        let mut tight = Vec::new();
        match edit::set_recovery(&open_named(&source, 9 * MIB), Some(percent), &mut tight) {
            Ok(_) => assert!(tight == roomy, "{percent}: held and streamed differ"),
            Err(e) => panic!("{percent} percent under 9 MiB: {e}"),
        }
    }
}
