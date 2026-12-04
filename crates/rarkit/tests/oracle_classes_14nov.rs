//! Where the old engine and rarkit part on archives the oracle fuzz
//! targets found on 14 Nov 2026, rarkit's answer is pinned here: in each
//! case the specification gives it and reference unrar 7.23 writes the
//! same bytes. The targets count the old engine's answer as a class of its
//! own and compare nothing there. The archives and the fuzz inputs are in
//! `fuzz/findings-14nov/`.
//!
//! - A filter record of length zero transforms nothing (SPEC-H2 3.6: "A
//!   record whose length is zero names an empty span and transforms
//!   nothing; it is not an error"). The old engine writes over the bytes
//!   just before such a record (`ORACLE_EMPTY_SPAN` in
//!   `fuzz/fuzz_targets/oracle_support.rs`).
//!   `empty-x86-span-at-member-end.rar`: a solid member of two bytes,
//!   `05 05`, with x86 call records of length zero at offset 2.
//!   `empty-x86-span-mid-member.rar`: a solid member of 4,641 bytes with
//!   such records at offsets 22 and 4,633; bytes 18 to 21 are
//!   `c7 05 1b f4` as decoded.
//! - `far-match-zeros-solid-successor.rar`: the second member, two
//!   bytes, is `00 00` in rarkit and in the reference; the old engine
//!   answers `86 86`. The fuzz script that made it wrote one match of
//!   length 2 at distance 1, which is the old engine's reading; rarkit and
//!   the reference read the same bits otherwise, and why is NOT YET KNOWN
//!   (an open item: `rar5_oracle_stream` still stops on this input).
//! - `oracle-refuses-solid-reach.rar`: a solid pair the old engine refuses
//!   ("match distance exceeds dictionary") and rarkit and the reference
//!   both extract whole; the far distance class.
//! - `oracle-inserts-three-bytes-solid.rar`: a chain of five members whose
//!   last, `text.txt`, the old engine answers with three extra bytes at
//!   2,309 and the rest shifted; rarkit's five members are reference
//!   unrar's, size and CRC32. NOT YET A CLASS: what the old engine reads
//!   differently is not known, so `rar5_oracle_reframe` still stops on
//!   this input.
//!
//! Width and memory: one thread, the default policy, archives of under
//! 10 KiB.

use std::sync::Arc;

use rarkit::{
    checksum::crc32, extract, Disposition, MemberInfo, MemberOutcome, RangeSource, ReadOptions,
    Result, Sink,
};

#[derive(Default)]
struct Keep {
    members: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Sink for Keep {
    type Out = Vec<u8>;
    fn open(&mut self, _m: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        Ok(Disposition::Write(Vec::new()))
    }
    fn close(
        &mut self,
        m: &MemberInfo<'_>,
        out: Option<Vec<u8>>,
        _o: &MemberOutcome,
    ) -> Result<()> {
        self.members
            .push((m.name.to_vec(), out.unwrap_or_default()));
        Ok(())
    }
}

fn members(bytes: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut sink = Keep::default();
    let source = Arc::new(bytes.to_vec()) as Arc<dyn RangeSource>;
    extract(vec![source], &ReadOptions::default(), &mut sink, &mut ()).expect("extracts");
    sink.members
}

#[test]
fn an_empty_x86_span_at_a_members_end_changes_none_of_its_bytes() {
    let got = members(include_bytes!(
        "../../../fuzz/findings-14nov/empty-x86-span-at-member-end.rar"
    ));
    assert_eq!(got.len(), 3);
    assert_eq!(got[1].0, b"m1.bin");
    assert_eq!(got[1].1, [0x05, 0x05]);
}

#[test]
fn an_empty_x86_span_inside_a_member_changes_none_of_the_bytes_before_it() {
    let got = members(include_bytes!(
        "../../../fuzz/findings-14nov/empty-x86-span-mid-member.rar"
    ));
    assert_eq!(got.len(), 3);
    assert_eq!(got[1].0, b"m1.bin");
    assert_eq!(got[1].1.len(), 4_641);
    assert_eq!(got[1].1[18..22], [0xc7, 0x05, 0x1b, 0xf4]);
}

#[test]
fn a_solid_successor_the_old_engine_reads_otherwise_is_unrars() {
    let got = members(include_bytes!(
        "../../../fuzz/findings-14nov/far-match-zeros-solid-successor.rar"
    ));
    assert_eq!(got.len(), 8);
    assert_eq!(got[1].0, b"m1.bin");
    assert_eq!(got[1].1, [0x00, 0x00]);
}

#[test]
fn a_solid_pair_the_old_engine_refuses_extracts_whole() {
    let got = members(include_bytes!(
        "../../../fuzz/findings-14nov/oracle-refuses-solid-reach.rar"
    ));
    let named: Vec<(&[u8], usize, u32)> = got
        .iter()
        .map(|(n, b)| (n.as_slice(), b.len(), crc32(b)))
        .collect();
    assert_eq!(
        named,
        [
            (&b"sub/rand.bin"[..], 1_500, 0x12b2_4368),
            (&b"sub/code.exe"[..], 3_000, 0x6dd7_1bbf),
        ]
    );
}

#[test]
fn a_chain_the_old_engine_answers_three_bytes_longer_inside_is_unrars() {
    let got = members(include_bytes!(
        "../../../fuzz/findings-14nov/oracle-inserts-three-bytes-solid.rar"
    ));
    let named: Vec<(&[u8], usize, u32)> = got
        .iter()
        .map(|(n, b)| (n.as_slice(), b.len(), crc32(b)))
        .collect();
    assert_eq!(
        named,
        [
            (&b"sub/rand.bin"[..], 1_500, 0xca29_3835),
            (&b"sub/code.exe"[..], 3_000, 0x2cf7_9cff),
            (&b"empty.txt"[..], 0, 0),
            (&b"rep.txt"[..], 1_800, 0xecbd_d659),
            (&b"text.txt"[..], 3_000, 0x70bd_7424),
        ]
    );
}
