//! In RAR 5 a compressed member continues the chain only when its own
//! solid bit is set (SPEC-F 3.6.3 item 1, "begins afresh when it is
//! clear"), and that holds for a member that declares no bytes.
//!
//! Found by `fuzz:rar5_oracle_stream` on 14 Nov 2026
//! (`fuzz/findings-14nov/rar5-empty-member-bit-clear-restarts.rar`): a
//! solid RAR 5 archive whose second member is compressed, declares 0
//! bytes, carries no packed bytes and has its solid bit CLEAR, and whose
//! third member, 130 bytes with its bit set, copies from far back.
//! Reference unrar 7.23 starts a fresh window at the empty member, so the
//! third member's copies read the fresh window's zeros: 130 zero bytes.
//! rarkit carried the first member's window through the empty member and
//! wrote that member's bytes instead, by a rule made for the RAR 2.0
//! genuine archive `d250_sol.rar`, whose empty member carries no bit to
//! read. Genuine rar 7.23, and this crate's writer, mark an empty member
//! inside a solid RAR 5 chain with the bit SET, so nothing genuine meets
//! the restart.
//!
//! Width and memory: one thread, the default policy, a 16 KiB archive.

use std::sync::Arc;

use rarkit::{
    extract, Disposition, MemberInfo, MemberOutcome, RangeSource, ReadOptions, Result, Sink,
};

#[derive(Default)]
struct Keep(Vec<(Vec<u8>, Vec<u8>)>);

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
        self.0.push((m.name.to_vec(), out.unwrap_or_default()));
        Ok(())
    }
}

#[test]
fn an_empty_rar5_member_with_its_bit_clear_starts_a_fresh_window() {
    let archive =
        include_bytes!("../../../fuzz/findings-14nov/rar5-empty-member-bit-clear-restarts.rar");
    let mut sink = Keep::default();
    let source = Arc::new(archive.to_vec()) as Arc<dyn RangeSource>;
    extract(vec![source], &ReadOptions::default(), &mut sink, &mut ()).expect("extracts");
    assert_eq!(sink.0[1].0, b"m1.bin");
    assert!(sink.0[1].1.is_empty());
    assert_eq!(sink.0[2].0, b"m2.bin");
    assert_eq!(sink.0[2].1, vec![0u8; 130], "the fresh window's zeros");
}
