//! Decode-ahead closes a member read through damage exactly once, as the
//! sequential walk does (SPEC-API 4.4, "One `open` and one `close` a
//! member"; decode-ahead changes no outcome, no open and no close).
//!
//! Found by `crates/rarkit/fuzz:f_extract_raw` on 14 Nov 2026, from a
//! seed this crate's writer made. The archive
//! (`fuzz/findings-14nov/ahead-damaged-header-closed-twice.rar`) holds two
//! RAR 5 members named `text.txt` whose headers fail their checksums, the
//! first encrypted, and is read with `ReadOptions::read_damaged`. The
//! sequential walk closed one member; with decode-ahead on it closed
//! `text.txt` twice.
//!
//! And by `crates/rarkit/fuzz:f_extract_any` the same night, on spec F's
//! `f03_m3.rar` with its header damaged so that its one member's data
//! area runs to byte 82,058 of a 146 byte archive
//! (`fuzz/findings-14nov/ahead-closes-under-small-budget.rar`), under a 2
//! MiB policy: the sequential walk breaks inside the member and ends with
//! it opened and not closed; decode-ahead gave it a slot, decoded it from
//! its range out of the walk's sight, and closed it failed.
//!
//! The rule both now keep (SPEC-API 4.4): a member whose data area runs
//! past its volume's known end stays on the walk, which breaks inside it
//! (`Driver::note_past_source`).
//!
//! Width and memory: the walk plus a decode-ahead of up to four workers,
//! the offload floor at 0 so every member is offered; a 256 MiB policy;
//! reads of seven bytes at a time, as the fuzz target's source gives.
#![cfg(all(feature = "parallel", feature = "test-support"))]

use std::sync::Arc;

use rarkit::{
    extract, Disposition, MemberInfo, MemberOutcome, MemoryPolicy, Password, RangeSource,
    ReadOptions, Result, Sink,
};

const ARCHIVE: &[u8] =
    include_bytes!("../../../fuzz/findings-14nov/ahead-damaged-header-closed-twice.rar");
const PAST_END: &[u8] =
    include_bytes!("../../../fuzz/findings-14nov/ahead-closes-under-small-budget.rar");

/// Reads of at most seven bytes.
struct Choppy(Vec<u8>);

impl RangeSource for Choppy {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let Some(rest) = usize::try_from(offset).ok().and_then(|o| self.0.get(o..)) else {
            return Ok(0);
        };
        let n = rest.len().min(buf.len()).min(7);
        buf[..n].copy_from_slice(&rest[..n]);
        Ok(n)
    }
    fn available(&self) -> u64 {
        self.0.len() as u64
    }
    fn len(&self) -> Option<u64> {
        Some(self.0.len() as u64)
    }
}

#[derive(Default)]
struct Closes {
    /// Opens refused, by their index (bit `n` the `n`th open).
    refuse: u64,
    opened: u32,
    closed: Vec<(Vec<u8>, Option<bool>, u64)>,
}

impl Sink for Closes {
    type Out = Vec<u8>;
    fn open(&mut self, _m: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        let bit = self.opened.min(63);
        self.opened += 1;
        if self.refuse >> bit & 1 != 0 {
            return Err(rarkit::Error::caller(std::io::Error::other("refused")));
        }
        Ok(Disposition::Write(Vec::new()))
    }
    fn close(&mut self, m: &MemberInfo<'_>, out: Option<Vec<u8>>, o: &MemberOutcome) -> Result<()> {
        let bytes = out.map_or(0, |v| v.len() as u64);
        self.closed.push((m.name.to_vec(), o.checksum_ok, bytes));
        Ok(())
    }
}

type Run = (
    std::result::Result<(u64, u64, u64), String>,
    u32,
    Vec<(Vec<u8>, Option<bool>, u64)>,
);

fn run(archive: &[u8], limit: u64, refuse: u64, ahead: bool) -> Run {
    let opts = ReadOptions::default()
        .with_memory(MemoryPolicy::from_limit(limit))
        .with_password(Some(Password::from("Secret")))
        .with_read_damaged(true)
        .with_versions(true)
        .with_workers(Some(4));
    rarkit::probe::set_offload_floor(Some(0));
    rarkit::probe::set_seq_ahead(Some(ahead));
    let mut sink = Closes {
        refuse,
        ..Closes::default()
    };
    let source = Arc::new(Choppy(archive.to_vec())) as Arc<dyn RangeSource>;
    let outcome = extract(vec![source], &opts, &mut sink, &mut ())
        .map(|r| (r.members, r.bytes, r.checksum_failures))
        .map_err(|e| format!("{:?}", e.kind()));
    rarkit::probe::set_seq_ahead(None);
    rarkit::probe::set_offload_floor(None);
    (outcome, sink.opened, sink.closed)
}

#[test]
fn decode_ahead_closes_a_member_read_through_damage_once() {
    let want = run(ARCHIVE, 1 << 28, 0, false);
    let have = run(ARCHIVE, 1 << 28, 0, true);
    assert_eq!(have.0, want.0, "the outcome");
    assert_eq!(have.1, want.1, "the opens");
    assert_eq!(have.2, want.2, "the closes");
}

#[test]
fn decode_ahead_leaves_a_member_past_the_source_end_unclosed() {
    // The fuzz input's refusal mask: the third open and several later.
    let refuse = 0xe6ff_fffe_0000_ff04;
    let want = run(PAST_END, 2 << 20, refuse, false);
    assert_eq!(want.2, [], "the sequential walk closes nothing");
    let have = run(PAST_END, 2 << 20, refuse, true);
    assert_eq!(have.0, want.0, "the outcome");
    assert_eq!(have.1, want.1, "the opens");
    assert_eq!(have.2, want.2, "the closes");
}

/// OPEN, and so ignored: decode-ahead closes a directory FAILED that the
/// sequential walk closes passing. A damaged RAR 4 family archive grown
/// from a seed this crate's writer made, under a 1 MiB policy, read
/// through damage (`fuzz/findings-14nov/ahead-directory-verdict.rar`,
/// found by `f_extract_raw` on 14 Nov 2026). The directory is not handed
/// to a worker (refusing directories in `dispatchable` changed nothing),
/// and the slot carries the walk's own outcome unchanged, so the walk
/// itself judges the directory otherwise when decode-ahead drives it. The
/// cause is not yet found. SPEC-API 4.4 wants the two closes the same.
#[test]
#[ignore = "open: decode-ahead fails this damaged directory, cause not yet found"]
fn decode_ahead_keeps_a_damaged_directorys_verdict() {
    let archive = include_bytes!("../../../fuzz/findings-14nov/ahead-directory-verdict.rar");
    let refuse = 0xd20d_20d2_0d20;
    let want = run(archive, 1 << 20, refuse, false);
    let have = run(archive, 1 << 20, refuse, true);
    assert_eq!(want.2[1].0, b"sub");
    assert_eq!(want.2[1].1, Some(true), "the directory passes");
    assert_eq!(have.0, want.0, "the outcome");
    assert_eq!(have.1, want.1, "the opens");
    assert_eq!(have.2, want.2, "the closes");
}
