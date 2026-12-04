//! A recovery record built by an edit and the policy the archive was
//! opened under (spec API 2, promise 3: a size that comes from archive
//! bytes is checked against `MemoryPolicy` before it is allocated, and an
//! excess is `LimitExceeded`, never an allocation failure). The record an
//! edit holds is sized by the archive's length, so a named limit, or a
//! memory cap of the environment the policy states, that cannot hold it
//! refuses the edit before its first byte. And what it holds is counted
//! in `memory::current` and `memory::peak` while it is held.
//!
//! One test in this binary, because the counters it reads are the
//! process's own.
//!
//! Width and memory: archives of 3 MiB, written and rewritten at the
//! default width; the most held is a copy of one archive and its record.

use std::sync::Arc;

use rarkit::{
    edit, Archive, ErrorKind, MemberSpec, MemoryPolicy, Payload, RangeSource, ReadOptions,
    Resource, WriteMethod, WriteOptions, Writer,
};

const ARCHIVE: usize = 3 << 20;

fn archive() -> Vec<u8> {
    let data: Vec<u8> = (0..ARCHIVE)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let mut writer = Writer::new(WriteOptions {
        method: WriteMethod::Stored,
        ..WriteOptions::default()
    })
    .expect("options");
    writer
        .add(MemberSpec {
            name: b"data.bin",
            payload: Payload::Bytes(&data),
            mtime: None,
            attributes: 0o644,
            host_os: rarkit::HostOs::Unix,
            is_directory: false,
        })
        .expect("add");
    let mut out = Vec::new();
    writer.finish_into(&mut out).expect("finish");
    out
}

fn open(bytes: &[u8], policy: MemoryPolicy) -> Archive {
    let mut opts = ReadOptions::default();
    opts.memory = policy;
    Archive::open(Arc::new(bytes.to_vec()) as Arc<dyn RangeSource>, &opts).expect("open")
}

fn refused_for_memory(archive: &Archive, cap: u64, why: &str) {
    let mut out = Vec::new();
    let err = edit::set_recovery(archive, Some(100), &mut out)
        .err()
        .unwrap_or_else(|| panic!("{why}: a 100 percent record of 3 MiB was built"));
    match err.kind() {
        ErrorKind::LimitExceeded {
            resource: Resource::WorkingMemory,
            needed,
            limit,
        } => {
            assert_eq!(*limit, cap, "{why}");
            assert!(*needed > cap, "{why}: {needed}");
        }
        other => panic!("{why}: {other:?}"),
    }
    assert!(out.is_empty(), "{why}: {} bytes written", out.len());
}

#[test]
fn an_edits_recovery_record_is_held_to_the_policy_and_counted() {
    let bytes = archive();

    // A named limit of 1 MiB cannot hold a 3 MiB record.
    let named = MemoryPolicy::from_limit(1 << 20);
    refused_for_memory(&open(&bytes, named), named.working_limit, "named");

    // Nor can an environment whose stated cap is 1 MiB, where no limit
    // was named.
    let capped = MemoryPolicy {
        environment_cap: 1 << 20,
        ..MemoryPolicy::default()
    };
    refused_for_memory(&open(&bytes, capped), 1 << 20, "environment cap");

    // Where it fits, it is built, and what was held to build it is
    // counted: at least the record itself, at its peak.
    let roomy = open(&bytes, MemoryPolicy::default());
    let before = rarkit::memory::current();
    rarkit::memory::reset_peak();
    let mut out = Vec::new();
    edit::set_recovery(&roomy, Some(50), &mut out).expect("a record that fits");
    let peak = rarkit::memory::peak();
    assert!(
        peak >= before + (ARCHIVE as u64) / 2,
        "peak {peak} over {before} before: the record was not counted"
    );
    assert_eq!(rarkit::memory::current(), before, "a charge left behind");
}
