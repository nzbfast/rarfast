//! A chain head the concurrent walk replays is priced as its own decode
//! priced it (SPEC-F 4.2, "The window a member needs"; SPEC-API 4.4,
//! "Output per member is identical to the sequential form").
//!
//! The archive, from `fuzz:rar5_oracle_reframe` on 14 Nov 2026
//! (`fuzz/findings-14nov/corrupt-member-before-window-over-limit.rar`), is
//! not solid by its main header and holds three compressed members of 4
//! MiB each: a damaged one with a 128 KiB dictionary, then one declaring
//! a 1 GiB dictionary with its solid bit clear, then one with the bit set
//! that continues it. Under a 128 MiB limit the head's own decode is
//! priced at its reach, the smaller of its dictionary and its size (4
//! MiB), in both entry points. `extract_parallel` decodes the head on a
//! worker, and the walk then REPLAYS it for the member that continues it;
//! the replay priced it at the whole declared dictionary, refused it as
//! `LimitExceeded { resource: Window }` and ended the operation, where
//! `extract` closes all three members (each fails its checksum) and ends
//! on the first member's `Corrupt`.
//!
//! Width and memory: `extract` on the calling thread and
//! `extract_parallel` at widths 1 to 4, under a 128 MiB working limit;
//! no member produces a byte.
#![cfg(feature = "parallel")]

use std::sync::{Arc, Mutex};

use rarkit::{
    extract, extract_parallel, Disposition, MemberInfo, MemberOutcome, MemoryPolicy, ParallelSink,
    RangeSource, ReadOptions, Result, Sink,
};

const ARCHIVE: &[u8] =
    include_bytes!("../../../fuzz/findings-14nov/corrupt-member-before-window-over-limit.rar");

#[derive(Default)]
struct Serial(Vec<Option<bool>>);

impl Sink for Serial {
    type Out = std::io::Sink;
    fn open(&mut self, _m: &MemberInfo<'_>) -> Result<Disposition<std::io::Sink>> {
        Ok(Disposition::Write(std::io::sink()))
    }
    fn close(
        &mut self,
        _m: &MemberInfo<'_>,
        _out: Option<std::io::Sink>,
        o: &MemberOutcome,
    ) -> Result<()> {
        self.0.push(o.checksum_ok);
        Ok(())
    }
}

#[derive(Default)]
struct Wide(Mutex<Vec<Option<bool>>>);

impl ParallelSink for Wide {
    type Out = std::io::Sink;
    fn open(&self, _m: &MemberInfo<'_>) -> Result<Disposition<std::io::Sink>> {
        Ok(Disposition::Write(std::io::sink()))
    }
    fn close(
        &self,
        _m: &MemberInfo<'_>,
        _out: Option<std::io::Sink>,
        o: &MemberOutcome,
    ) -> Result<()> {
        self.0.lock().unwrap().push(o.checksum_ok);
        Ok(())
    }
}

fn source() -> Vec<Arc<dyn RangeSource>> {
    vec![Arc::new(ARCHIVE.to_vec()) as Arc<dyn RangeSource>]
}

#[test]
fn a_replayed_head_is_priced_at_its_reach_as_its_own_decode_was() {
    let opts = ReadOptions::default().with_memory(MemoryPolicy::from_limit(128 << 20));
    let mut serial = Serial::default();
    let want = extract(source(), &opts, &mut serial, &mut ())
        .map(|r| r.members)
        .map_err(|e| format!("{:?}", e.kind()));
    assert_eq!(serial.0, [Some(false); 3], "sequential closes");
    assert!(want.is_err(), "the first member's damage ends the run");
    for width in 1..=4 {
        let wide = Wide::default();
        let have = extract_parallel(source(), &opts, &wide, width)
            .map(|r| r.members)
            .map_err(|e| format!("{:?}", e.kind()));
        assert_eq!(have, want, "width {width}: the outcome");
        assert_eq!(
            *wide.0.lock().unwrap(),
            serial.0,
            "width {width}: the closes"
        );
    }
}
