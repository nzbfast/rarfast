//! `rarkit::rev5` given what its public types allow but no parsed file
//! holds (API 2.1: no panic on any input).
//!
//! `RevInfo` has public fields, so `repair` may be handed one a caller
//! built or changed. It trusted them: a table shorter than `data_count`
//! was an index out of bounds, a row whose element wrapped to a data
//! column panicked in the field's inverse, and a payload range ending
//! before it began passed its check empty and then overflowed its
//! offset. Each is now `RecoveryDamaged`.
//!
//! `parity::encode` left the last byte of an odd-length parity shard
//! zero; the code is over 2-byte words, and an odd length is refused.
//!
//! `create` took a declared length at the top of a `u64` into the padded
//! payload length, which overflowed; a data volume longer than a table
//! row may say is refused. And under a named limit its table stage held
//! a 1 MiB buffer for every worker the policy allows, whatever the limit.
//!
//! Width and memory: three data volumes of 4 KiB, the default policy.

use std::sync::{Arc, Mutex};

use rarkit::rev5::{self, parity, RepairSet, RevInfo, RevOptions};
use rarkit::{ErrorKind, MemoryPolicy, RangeSource, RecoveryFailure};

fn volumes() -> Vec<Vec<u8>> {
    (0..3u64)
        .map(|i| rarkit_testdata::scramble(0x62_0000 + i, 4 << 10))
        .collect()
}

fn rev_of(volumes: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let data: Vec<Arc<dyn RangeSource>> = volumes
        .iter()
        .map(|v| Arc::new(v.clone()) as Arc<dyn RangeSource>)
        .collect();
    let mut rev: Vec<Vec<u8>> = Vec::new();
    rev5::create(
        &data,
        2,
        &RevOptions {
            memory: MemoryPolicy::default(),
        },
        &mut rev,
    )
    .unwrap();
    rev
}

struct Shared(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Shared {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Repair volume 0 from the first `.rev`, its header as `change` leaves
/// it; `None` where the call panicked.
fn repair_with(change: impl FnOnce(&mut RevInfo)) -> Option<rarkit::Result<Vec<u8>>> {
    let volumes = volumes();
    let rev = rev_of(&volumes);
    let mut info = rev5::inspect(&rev[0].as_slice()).unwrap();
    change(&mut info);
    let written = Arc::new(Mutex::new(Vec::new()));
    let sink = written.clone();
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let set = RepairSet {
            // Volume 0 missing; every other position present, those past
            // the real three standing in with volume 1's bytes.
            data: (0..info.data_count as usize)
                .map(|j| {
                    (j != 0).then(|| {
                        Arc::new(volumes[j.min(volumes.len() - 1)].clone()) as Arc<dyn RangeSource>
                    })
                })
                .collect(),
            recovery: vec![(&info, Arc::new(rev[0].clone()) as Arc<dyn RangeSource>)],
        };
        rev5::repair(
            &set,
            &MemoryPolicy::default(),
            &mut |_| Ok(Box::new(Shared(sink.clone()))),
            &mut (),
        )
        .map(|_| written.lock().unwrap().clone())
    }))
    .ok()
}

fn assert_damaged(answer: Option<rarkit::Result<Vec<u8>>>) {
    let answer = answer.expect("rev5::repair panicked");
    match answer {
        Err(e) => assert!(
            matches!(
                e.kind(),
                ErrorKind::Recovery(RecoveryFailure::RecoveryDamaged)
            ),
            "{:?}",
            e.kind()
        ),
        Ok(_) => panic!("an inconsistent header was repaired from"),
    }
}

#[test]
fn the_untouched_header_is_the_control() {
    let answer = repair_with(|_| {}).expect("no panic").unwrap();
    assert_eq!(answer, volumes()[0]);
}

#[test]
fn a_table_shorter_than_its_count_is_refused() {
    // Five volumes counted, three rows in the table.
    assert_damaged(repair_with(|info| info.data_count = 5));
}

#[test]
fn a_row_whose_element_wraps_into_a_data_column_is_refused() {
    // Row + k = 65,536, which is 0 in 16 bits: data column 0's element,
    // a zero denominator in the Cauchy cell.
    assert_damaged(repair_with(|info| info.row = 65_536 - info.data_count));
}

#[test]
fn a_payload_range_that_ends_before_it_starts_is_refused() {
    // An empty range passes a CRC32 of 0; the rebuild then reads from
    // `payload.start + at`, past the top of a u64.
    assert_damaged(repair_with(|info| {
        info.payload = std::ops::Range {
            start: u64::MAX,
            end: 0,
        };
        info.payload_crc = 0;
    }));
}

#[test]
fn an_odd_length_parity_shard_is_refused_not_left_short() {
    let data = [1u8, 2, 3];
    let mut out = [0xAAu8; 3];
    let answer = parity::encode(&[&data], &mut [&mut out]);
    assert!(answer.is_err(), "encoded {out:?} from an odd length");
    let data = [1u8, 2, 3, 4];
    let mut out = [0u8; 4];
    parity::encode(&[&data], &mut [&mut out]).unwrap();
}

/// A source declaring the top of a `u64`, serving nothing.
struct Huge;

impl RangeSource for Huge {
    fn read_at(&self, _: u64, _: &mut [u8]) -> std::io::Result<usize> {
        Ok(0)
    }
    fn available(&self) -> u64 {
        0
    }
    fn len(&self) -> Option<u64> {
        Some(u64::MAX)
    }
}

#[test]
fn create_refuses_a_volume_longer_than_a_table_row_may_say() {
    let data: Vec<Arc<dyn RangeSource>> = vec![Arc::new(Huge), Arc::new(vec![1u8, 2, 3])];
    let answer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut rev: Vec<Vec<u8>> = Vec::new();
        rev5::create(
            &data,
            1,
            &RevOptions {
                memory: MemoryPolicy::default(),
            },
            &mut rev,
        )
        .map(|_| rev.len())
    }))
    .expect("rev5::create panicked");
    match answer {
        Err(e) => assert!(
            matches!(e.kind(), ErrorKind::Unsupported(_)),
            "{:?}",
            e.kind()
        ),
        Ok(n) => panic!("wrote {n} volumes over a 2^64-byte source"),
    }
}

#[test]
fn a_named_limit_bounds_the_table_stage_too() {
    // Eight workers allowed, a named limit of 3 MiB: one row of 4 KiB and
    // its read buffer fit, eight table buffers of 1 MiB do not.
    let data: Vec<Arc<dyn RangeSource>> = (0..8u64)
        .map(|i| {
            Arc::new(rarkit_testdata::scramble(0x53_0000 + i, 4 << 10)) as Arc<dyn RangeSource>
        })
        .collect();
    let policy = MemoryPolicy {
        max_workers: 8,
        ..MemoryPolicy::from_limit(3 << 20)
    };
    assert!(policy.limit_named);
    let mut rev: Vec<Vec<u8>> = Vec::new();
    let report = rev5::create(&data, 1, &RevOptions { memory: policy }, &mut rev).unwrap();
    assert!(
        report.peak_working_memory <= policy.working_limit,
        "peak {} over a named {}",
        report.peak_working_memory,
        policy.working_limit
    );
}
