//! A tight named budget never turns a member the sequential path decodes
//! into a refusal on the concurrent path (SPEC-API 8.3: "Breadth never
//! turns a member that would have decoded into a refusal"; 8.4.1 item 3:
//! "the bytes delivered never depend on the cap or on the width").
//!
//! FOUND by `crates/rarkit/fuzz:f_extract_parallel` in the pre-publish
//! campaign of 10 Nov 2026 (aarch64), input
//! `crash-d2e8a7cb40b5c7f50ad4f7c5a17cb606e0dbb082`, 13 bytes, kept below
//! as [`FUZZ_INPUT`] and deliberately not a committed seed: `r420_m5.rar`
//! with ten bytes exclusive-ored in from offset 156, under
//! `from_limit(1 MiB)`. `extract` decoded `SUB/NESTED/DEEP.TXT` whole and
//! good; `extract_parallel` closed it `Some(false)` with no bytes, at every
//! width from 1 to 4, on `LimitExceeded { resource: BlockBuffer }`.
//!
//! THE DAMAGE IS INCIDENTAL. It only hid the members behind it from the
//! up-front account, so a 1 MiB budget got as far as the walk. The INTACT
//! archive shows the same thing under every named budget from 1,250,000
//! to 1,550,000 bytes: the up-front account admits the read, the walk
//! decodes the first member on its own decoder and keeps it, and the pool
//! then priced a NEVER-STARTED worker's first member at its window alone,
//! while the RAR 5 decoder that worker builds holds its tables beside the
//! window (8.4.1 item 1's FIXED part, one mebibyte as built). The two
//! decoders together pass the cap, and the worker's first block buffer
//! growth is refused (item 7). The sequential path decodes every member
//! on the one decoder it kept, inside the cap.
//!
//! In a test binary of its own because the offload floor it sets is per
//! thread and the memory counters are process-wide.

#![cfg(all(feature = "parallel", feature = "test-support"))]

use std::sync::{Arc, Mutex};

use rarkit::{
    extract, extract_parallel, Disposition, MemberInfo, MemberOutcome, MemoryPolicy, ParallelSink,
    RangeSource, ReadOptions, Result, Sink,
};

const R420: &[u8] = include_bytes!("../../../specs/vectors-F/archives/r420_m5.rar");

/// The fuzz input as found: vector 12 (`r420_m5.rar`), budget byte 0
/// (1 MiB), width byte 0 (width 1, outputs bound 1), then the damage,
/// exclusive-ored in at `12 * 13`.
const FUZZ_INPUT: [u8; 13] = [
    0x0c, 0x00, 0x00, 0x00, 0x2e, 0x00, 0x00, 0x00, 0x09, 0x63, 0x5d, 0x31, 0x15,
];

/// Name, verdict, bytes, CRC32 of the bytes.
type Seen = (Vec<u8>, Option<bool>, u64, u32);

fn crc(data: &[u8]) -> u32 {
    let mut c = rarkit::checksum::Crc32::default();
    c.update(data);
    c.finish()
}

#[derive(Default)]
struct Serial(Vec<Seen>);

impl Sink for Serial {
    type Out = Vec<u8>;
    fn open(&mut self, m: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        if m.is_directory {
            return Ok(Disposition::Skip);
        }
        Ok(Disposition::Write(Vec::new()))
    }
    fn close(&mut self, m: &MemberInfo<'_>, out: Option<Vec<u8>>, o: &MemberOutcome) -> Result<()> {
        let sum = out.as_deref().map_or(0, crc);
        self.0.push((m.name.to_vec(), o.checksum_ok, o.bytes, sum));
        Ok(())
    }
}

#[derive(Default)]
struct Wide(Mutex<Vec<Seen>>);

impl ParallelSink for Wide {
    type Out = Vec<u8>;
    fn open(&self, m: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        if m.is_directory {
            return Ok(Disposition::Skip);
        }
        Ok(Disposition::Write(Vec::new()))
    }
    fn close(&self, m: &MemberInfo<'_>, out: Option<Vec<u8>>, o: &MemberOutcome) -> Result<()> {
        let sum = out.as_deref().map_or(0, crc);
        self.0.lock().expect("the sink's own lock").push((
            m.name.to_vec(),
            o.checksum_ok,
            o.bytes,
            sum,
        ));
        Ok(())
    }
}

fn options(limit: u64) -> ReadOptions {
    ReadOptions::default()
        .with_memory(MemoryPolicy::from_limit(limit))
        .with_password(Some(rarkit::Password::from("Secret")))
}

/// Both drivers on `bytes` under `limit`: the sequential answer, then the
/// concurrent one at every width from 1 to 4, each held to it member for
/// member.
fn agree(bytes: &[u8], limit: u64, label: &str) -> Vec<Seen> {
    rarkit::probe::set_offload_floor(Some(0));
    let opts = options(limit);
    let mut serial = Serial::default();
    let want = extract(
        vec![Arc::new(bytes.to_vec()) as Arc<dyn RangeSource>],
        &opts,
        &mut serial,
        &mut (),
    );
    for width in 1..=4 {
        let wide = Wide::default();
        let have = extract_parallel(
            vec![Arc::new(bytes.to_vec()) as Arc<dyn RangeSource>],
            &opts,
            &wide,
            width,
        );
        let seen = wide.0.into_inner().expect("the sink's own lock");
        assert_eq!(
            serial.0, seen,
            "{label}, limit {limit}, width {width}: the members as closed \
             (sequential {want:?}, concurrent {have:?})"
        );
        assert_eq!(
            want.as_ref()
                .ok()
                .map(|r| (r.members, r.bytes, r.checksum_failures)),
            have.as_ref()
                .ok()
                .map(|r| (r.members, r.bytes, r.checksum_failures)),
            "{label}, limit {limit}, width {width}: the report"
        );
        assert_eq!(
            want.as_ref().err().map(|e| format!("{:?}", e.kind())),
            have.as_ref().err().map(|e| format!("{:?}", e.kind())),
            "{label}, limit {limit}, width {width}: the error"
        );
    }
    rarkit::probe::set_offload_floor(None);
    serial.0
}

#[test]
fn an_intact_archive_under_a_tight_named_budget_decodes_on_every_width() {
    for limit in (1_250_000u64..=1_600_000).step_by(50_000) {
        let seen = agree(R420, limit, "r420_m5.rar intact");
        // The sequential path's own answer, so the equality above is not
        // an agreement on a refusal: every member good and whole.
        assert_eq!(seen.len(), 4, "limit {limit}: {seen:?}");
        assert!(
            seen.iter().all(|m| m.1 == Some(true)),
            "limit {limit}: {seen:?}"
        );
    }
}

#[test]
fn the_fuzz_input_as_found() {
    let data = FUZZ_INPUT;
    let mut bytes = R420.to_vec();
    let at = usize::from(data[0]) * 13 % bytes.len();
    for (i, b) in data[3..].iter().enumerate() {
        bytes[at + i] ^= b;
    }
    let seen = agree(&bytes, 1 << 20, "the fuzz input");
    // DEEP.TXT's own bytes are intact: the damage is in the header after
    // it, which ends the walk on `HeaderChecksum`.
    assert_eq!(
        seen.iter()
            .find(|m| m.0 == b"SUB/NESTED/DEEP.TXT")
            .map(|m| (m.1, m.2)),
        Some((Some(true), 520)),
        "{seen:?}"
    );
}
