//! A RAR 4 repair's working memory against `repair_limit` (spec L 3.8:
//! working memory fits the limit).
//!
//! The repair charged the record's data area against the limit and then
//! held its rebuilt sectors beside that area, uncharged, reporting a peak
//! of the area plus 512 bytes a sector: with the limit set to the area, a
//! repair of one sector reported a peak past the limit it had accepted.
//! The rebuilt sectors are now charged as they are made, the area is
//! dropped before the copy, and the copy's buffer takes what is left.
//!
//! Width and memory: one stored member of 64 KiB, one worker.

use rarkit::memory::MemoryPolicy;
use rarkit::{
    ErrorKind, FilterPolicy, HostOs, MemberSpec, Payload, Rar4Version, ReadOptions, Resource,
    WriteFormat, WriteMethod, WriteOptions, Writer,
};

fn archive() -> Vec<u8> {
    let data = rarkit_testdata::scramble(0x64_c000, 64 << 10);
    let mut writer = Writer::new(WriteOptions {
        format: WriteFormat::Rar4(Rar4Version::V40),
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
        ..MemoryPolicy::from_limit(64 << 20)
    })
}

/// The record's data area: what a repair under a limit of one byte is
/// refused as needing.
fn area(file: &[u8]) -> u64 {
    let mut out = Vec::new();
    let error = rarkit::recovery::repair_inline(&file.to_vec(), &options(1), &mut out).unwrap_err();
    match error.kind() {
        ErrorKind::LimitExceeded { needed, .. } => *needed,
        other => panic!("{other:?}"),
    }
}

/// Sectors 2, 3 and 4 damaged: three congruence classes.
fn damaged(whole: &[u8], sectors: usize) -> Vec<u8> {
    let mut file = whole.to_vec();
    for s in 2..2 + sectors {
        file[s * 512 + 100] ^= 0x5a;
    }
    file
}

#[test]
fn a_rebuilt_sector_is_charged_beside_the_area() {
    let whole = archive();
    let area = area(&whole);
    let file = damaged(&whole, 1);
    let mut out = Vec::new();
    match rarkit::recovery::repair_inline(&file, &options(area), &mut out) {
        Err(e) => match e.kind() {
            ErrorKind::LimitExceeded {
                resource: Resource::RepairWork,
                needed,
                limit,
            } => {
                assert_eq!(*limit, area);
                assert!(*needed > area, "needed {needed}");
            }
            other => panic!("{other:?}"),
        },
        Ok(report) => assert!(
            report.peak_working_memory <= area,
            "peak {} under a limit of {area}",
            report.peak_working_memory
        ),
    }
}

#[test]
fn room_for_the_area_and_its_sectors_mends_within_the_limit() {
    let whole = archive();
    let area = area(&whole);
    let limit = area + 3 * 512;
    let file = damaged(&whole, 3);
    let mut out = Vec::new();
    let report = rarkit::recovery::repair_inline(&file, &options(limit), &mut out).unwrap();
    assert_eq!(out, whole);
    assert!(
        report.peak_working_memory <= limit,
        "peak {} under a limit of {limit}",
        report.peak_working_memory
    );
}
