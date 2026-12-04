//! `rev5::create` under a NAMED memory ceiling (API 8, `limit_named`;
//! spec L section 2: a plan that needs more than the caller allows is
//! `LimitExceeded { resource: RepairWork }` before anything is written).
//!
//! The encoder holds whole recovery rows, each the largest data volume's
//! length made even, and a read buffer beside them. It sized its batch as
//! `(repair_limit / payload).clamp(1, ..)`, so a row that did not fit was
//! held all the same and nothing was refused (sweep of 9 Nov 2026, item
//! E3). The command line's `rv` already refuses, before writing, a set
//! whose one recovery volume cannot fit a named `-mm`; the library now
//! keeps the same rule: under a named limit, one row and the read buffer
//! must fit `working_limit`, or the call is refused before a volume is
//! asked for, and what it reports as its peak counts what it held.
//!
//! An unnamed policy is an allowance, not a ceiling, and keeps writing at
//! least one row at a time.
//!
//! Width and memory: two data volumes of 3 MiB, one worker.

use std::sync::Arc;

use rarkit::rev5::{self, RevOptions};
use rarkit::{ErrorKind, MemoryPolicy, RangeSource, Resource};

const MIB: u64 = 1 << 20;

fn data() -> Vec<Arc<dyn RangeSource>> {
    (0..2u64)
        .map(|i| {
            Arc::new(rarkit_testdata::scramble(0xe3_0000 + i, 3 * MIB as usize))
                as Arc<dyn RangeSource>
        })
        .collect()
}

fn policy(limit: u64, named: bool) -> MemoryPolicy {
    MemoryPolicy {
        max_workers: 1,
        limit_named: named,
        ..MemoryPolicy::from_limit(limit)
    }
}

#[test]
fn a_named_ceiling_too_small_for_one_row_is_refused_before_writing() {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let error = rev5::create(
        &data(),
        2,
        &RevOptions {
            memory: policy(2 * MIB, true),
        },
        &mut out,
    )
    .expect_err("one row of 3 MiB under a named 2 MiB");
    match error.kind() {
        ErrorKind::LimitExceeded {
            resource: Resource::RepairWork,
            needed,
            limit,
        } => {
            assert_eq!(*limit, 2 * MIB);
            assert!(
                *needed > 3 * MIB,
                "needed {needed}: one row and the read buffer"
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(out.is_empty(), "a volume was written before the refusal");
}

#[test]
fn a_named_ceiling_that_holds_one_row_is_kept_and_counted() {
    for limit in [5 * MIB, 8 * MIB, 64 * MIB] {
        let mut out: Vec<Vec<u8>> = Vec::new();
        let report = rev5::create(
            &data(),
            3,
            &RevOptions {
                memory: policy(limit, true),
            },
            &mut out,
        )
        .unwrap_or_else(|e| panic!("{limit}: {e}"));
        assert_eq!(out.len(), 3);
        assert!(
            report.peak_working_memory <= limit,
            "{limit}: reported {} past the named ceiling",
            report.peak_working_memory
        );
        assert!(
            report.peak_working_memory >= 3 * MIB + MIB,
            "{limit}: reported {}, less than one row and the read buffer",
            report.peak_working_memory
        );
        // The bytes do not depend on the ceiling.
        let mut free: Vec<Vec<u8>> = Vec::new();
        rev5::create(
            &data(),
            3,
            &RevOptions {
                memory: policy(1 << 30, false),
            },
            &mut free,
        )
        .unwrap();
        assert_eq!(out, free, "{limit}");
    }
}

#[test]
fn an_unnamed_allowance_still_writes_one_row_at_a_time() {
    let mut out: Vec<Vec<u8>> = Vec::new();
    rev5::create(
        &data(),
        2,
        &RevOptions {
            memory: policy(2 * MIB, false),
        },
        &mut out,
    )
    .expect("an allowance is not a ceiling");
    assert_eq!(out.len(), 2);
}
