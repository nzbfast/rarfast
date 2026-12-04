//! An edit is linear in the member count (spec G 3.15 rewrites from the
//! block walk; nothing in it needs more than one pass over the members).
//!
//! The rewrite asked `Archive::members().nth(index)` for each file block,
//! which walks the member list from its start every time: quadratic. A
//! lock of 80,000 members took 79.6 s in release on a laptop (sweep of 9
//! Nov 2026, item E7).
//!
//! Pinned here by a RATIO, so the machine's speed drops out: a lock of
//! ten times the members may take at most 40 times as long (linear is
//! about 10, the quadratic walk about 100). Each figure is the best of
//! three, so a stall on a loaded box does not decide it.
//!
//! Width and memory: stored archives of 2,000 and 20,000 empty members,
//! about 1 MiB, the calling thread.

use std::sync::Arc;
use std::time::{Duration, Instant};

use rarkit::{
    edit, Archive, HostOs, MemberSpec, Payload, RangeSource, ReadOptions, WriteFormat, WriteMethod,
    WriteOptions, Writer,
};

fn archive(members: usize) -> Vec<u8> {
    let mut writer = Writer::new(WriteOptions {
        format: WriteFormat::Rar5,
        method: WriteMethod::Stored,
        host_os: HostOs::Unix,
        ..WriteOptions::default()
    })
    .unwrap();
    let names: Vec<String> = (0..members)
        .map(|i| format!("d{:03}/f{i:06}", i / 1000))
        .collect();
    for name in &names {
        writer
            .add(MemberSpec {
                name: name.as_bytes(),
                payload: Payload::Bytes(b""),
                mtime: None,
                attributes: 0o100644,
                host_os: HostOs::Unix,
                is_directory: false,
            })
            .unwrap();
    }
    let mut out = Vec::new();
    writer.finish_into(&mut out).unwrap();
    out
}

fn lock_time(bytes: &[u8]) -> Duration {
    let src = Archive::open(
        Arc::new(bytes.to_vec()) as Arc<dyn RangeSource>,
        &ReadOptions::default(),
    )
    .unwrap();
    (0..3)
        .map(|_| {
            let mut out = Vec::with_capacity(bytes.len() + 64);
            let started = Instant::now();
            edit::lock(&src, &mut out).unwrap();
            started.elapsed()
        })
        .min()
        .unwrap()
}

#[test]
fn a_lock_of_ten_times_the_members_takes_about_ten_times_as_long() {
    let small = lock_time(&archive(2_000));
    let large = lock_time(&archive(20_000));
    let ratio = large.as_secs_f64() / small.as_secs_f64().max(1e-6);
    assert!(
        ratio < 40.0,
        "2,000 members {small:?}, 20,000 members {large:?}: {ratio:.1} times"
    );
}
