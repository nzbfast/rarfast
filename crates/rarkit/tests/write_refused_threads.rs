//! A write on a host that refuses every new thread: the writer's helper
//! threads are a CEILING (SPEC-API 7.2), so a refused one is work done on
//! the writing thread, never a panic, and the archive is the same bytes.
//!
//! Item 5.10 of the review of 11 Nov 2026. The stored copy's digest
//! beside it, its read-ahead stages and the encrypted chains ahead were
//! started with `std::thread::Scope::spawn`, which panics when the host
//! will not start a thread.
//!
//! **Run by hand, and on macOS only.** The test exhausts its OWN
//! process's threads, which macOS bounds per process
//! (`kern.num_taskthreads`). Linux bounds them per USER, so the same test
//! there would refuse threads to every other process of the user, other
//! test runs included. It is `#[ignore]` for that reason:
//!
//!     cargo test -p rarkit --test write_refused_threads -- --ignored
//!
//! Width: the writes run at `workers: Some(4)`, so the pools are built
//! four wide before the threads are exhausted. Memory: three members of
//! 6 MiB, held, and about 16,000 parked threads of 16 KiB stacks.

#![cfg(target_os = "macos")]

use rarkit::{
    Entropy, FilterPolicy, HostOs, MemberSpec, Password, Payload, WriteFormat, WriteMethod,
    WriteOptions, Writer,
};
use std::io::Cursor;

const MEMBER: usize = 6 << 20;

fn data(seed: u8) -> Vec<u8> {
    (0..MEMBER)
        .map(|i| (i as u32).wrapping_mul(2_654_435_761).to_le_bytes()[3] ^ seed)
        .collect()
}

/// The three shapes that reach a scoped spawn: members held (the digest
/// beside the copy), members from a reader (the read-ahead stages), and
/// readers enciphered ahead on chains.
fn write(members: &[Vec<u8>], readers: bool, chains: bool) -> rarkit::Result<Vec<u8>> {
    let mut writer = Writer::new(WriteOptions {
        format: WriteFormat::Rar5,
        method: WriteMethod::Stored,
        password: Some(Password::from("refused")),
        entropy: Entropy::Seeded([1; 32]),
        filters: FilterPolicy::Off,
        host_os: HostOs::Unix,
        workers: Some(4),
        encrypted_read_ahead: chains,
        ..WriteOptions::default()
    })?;
    let names: Vec<Vec<u8>> = (0..members.len())
        .map(|i| format!("m{i}.bin").into_bytes())
        .collect();
    let mut sources: Vec<&[u8]> = members.iter().map(Vec::as_slice).collect();
    for (name, source) in names.iter().zip(sources.iter_mut()) {
        let size = source.len() as u64;
        let payload = if readers {
            Payload::Reader {
                reader: source,
                size,
                crc32: None,
            }
        } else {
            Payload::Bytes(source)
        };
        writer.add(MemberSpec {
            name,
            payload,
            mtime: None,
            attributes: 0o644,
            host_os: HostOs::Unix,
            is_directory: false,
        })?;
    }
    let mut out = Cursor::new(Vec::new());
    writer.finish_seek(&mut out)?;
    Ok(out.into_inner())
}

/// Parks threads until the host refuses one, and lets them go on drop.
struct Exhausted {
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Exhausted {
    fn now() -> Exhausted {
        let mut threads = Vec::new();
        loop {
            let spawned = std::thread::Builder::new()
                .stack_size(16 << 10)
                .spawn(std::thread::park);
            match spawned {
                Ok(handle) => threads.push(handle),
                Err(_) => break,
            }
            assert!(threads.len() < 100_000, "the host never refused a thread");
        }
        Exhausted { threads }
    }
}

impl Drop for Exhausted {
    fn drop(&mut self) {
        for handle in self.threads.drain(..) {
            handle.thread().unpark();
            let _ = handle.join();
        }
    }
}

#[test]
#[ignore = "exhausts the process's threads; run by hand on macOS"]
fn a_write_on_a_host_that_refuses_threads_is_the_same_archive() {
    let members: Vec<Vec<u8>> = (0..3u8).map(data).collect();
    let shapes = [(false, false), (true, false), (true, true)];
    // Every pool the writes use is built here, before any refusal.
    let want: Vec<Vec<u8>> = shapes
        .iter()
        .map(|&(readers, chains)| write(&members, readers, chains).expect("threads free"))
        .collect();

    let exhausted = Exhausted::now();
    let refused = std::thread::Builder::new().spawn(|| ()).is_err();
    let got: Vec<std::thread::Result<rarkit::Result<Vec<u8>>>> = shapes
        .iter()
        .map(|&(readers, chains)| std::panic::catch_unwind(|| write(&members, readers, chains)))
        .collect();
    let parked = exhausted.threads.len();
    drop(exhausted);
    assert!(refused, "the host still starts threads after {parked}");

    let mut faults = Vec::new();
    for ((shape, want), got) in shapes.iter().zip(&want).zip(got) {
        match got {
            Err(_) => faults.push(format!("{shape:?}: the write panicked")),
            Ok(Err(e)) => faults.push(format!("{shape:?}: {e}")),
            Ok(Ok(bytes)) if &bytes != want => {
                faults.push(format!("{shape:?}: other bytes"));
            }
            Ok(Ok(_)) => {}
        }
    }
    assert!(
        faults.is_empty(),
        "{parked} threads parked:\n{}",
        faults.join("\n")
    );
}
