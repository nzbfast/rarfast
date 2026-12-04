//! A block wholly PAST its member's declared end, on EVERY decode arm:
//! the serial walk, the one-thread walk, the tape waves, the piped lanes,
//! the chain's decode-ahead, and a member that declares zero bytes.
//!
//! SPEC-H2 3.1 gives two answers there, and which one is decided by the
//! block alone, never by the arm that decodes it:
//!
//! - **Tables that do not read** (over-subscribed, cut by the block's
//!   end, or an EMPTY MAIN table that a symbol is then read from): the
//!   member passes, nothing of the block applies, the member's decode
//!   ENDS there and the set in force is DROPPED, so a later member that
//!   leans on the carried set fails `EmptyTable` at its first symbol.
//! - **A symbol that fails** (`EmptyTable` at a symbol read among them,
//!   which a match under a distance table with no code is): the symbol
//!   ends its block, the member passes, the decode goes on with the
//!   member's next block, and the set in force is KEPT.
//!
//! And 3.4: a list with no code "is legal as long as no symbol is asked of
//! it", so a block that sends an empty main table and reads nothing under
//! it is no failure at all, and the member's next block is decoded.
//!
//! The chain: M0 declares 3 bytes (or none) and owns up to three blocks,
//! `aaa` under the default set, the block under test, and a last block;
//! M1 leans on the set in force and spells `xy`.
//!
//! Before 11 Nov 2026 the arms gave opposite verdicts on one chain: the
//! serial and one-thread walks took a symbol's `EmptyTable` after a
//! symbol that writes nothing for a table that did not read, the tape
//! walk did not; the decode-ahead carried a set the serial walk had
//! dropped; and the zero byte member's walk kept a set whose main table
//! failed a symbol read and went on to its next block.
//!
//! Pool width and memory: the calling thread, or the decoder's own scoped
//! lanes at widths of 2 and 4; one 128 KiB window and blocks of under
//! 700 bytes.

use super::*;

/// The block under test, which lies wholly past M0's declared end.
#[derive(Clone, Copy, Debug)]
enum Past {
    /// A filter record, which writes nothing, then a match under a
    /// distance table with no code: a symbol's `EmptyTable` after a symbol.
    FilterThenEmptyDistance,
    /// The same match as the block's FIRST symbol.
    EmptyDistanceFirst,
    /// An empty main table, and a symbol read under it.
    EmptyMainAsked,
    /// An empty main table, and no symbol read under it (3.4: legal).
    EmptyMainUnasked,
    /// Main code lengths that over-subscribe the code.
    OverSubscribed,
}

const EVERY: [Past; 5] = [
    Past::FilterThenEmptyDistance,
    Past::EmptyDistanceFirst,
    Past::EmptyMainAsked,
    Past::EmptyMainUnasked,
    Past::OverSubscribed,
];

impl Past {
    /// Whether SPEC-H2 3.1 has the set in force dropped and the member's
    /// decode ended at this block.
    fn drops(self) -> bool {
        matches!(self, Past::EmptyMainAsked | Past::OverSubscribed)
    }

    fn block(self) -> Vec<u8> {
        let mut block = BlockBuilder::default();
        match self {
            Past::FilterThenEmptyDistance => {
                block.distance = vec![0; block.distance.len()];
                // A delta record of 8 bytes at the block's start: past the
                // declared end, and never completed by the stream.
                block.filter(0, 8, 0, 1);
                block.main_code(262);
                block.raw(0, 6);
            }
            Past::EmptyDistanceFirst => {
                block.distance = vec![0; block.distance.len()];
                block.main_code(262);
                block.raw(0, 6);
            }
            Past::EmptyMainAsked => {
                block.main = vec![0; block.main.len()];
                block.raw(0, 9);
            }
            Past::EmptyMainUnasked => {
                block.main = vec![0; block.main.len()];
            }
            Past::OverSubscribed => {
                block.main = vec![1; block.main.len()];
            }
        }
        block.finish(true, false)
    }

    /// The member's last block: for a set the block keeps, `b` leaning on
    /// it; for any other, its own default set, so a decode that wrongly
    /// went on past a dropped set would put a set back in force.
    fn last(self) -> Vec<u8> {
        let mut block = BlockBuilder::default();
        block.literals(b"b");
        let keeps = matches!(
            self,
            Past::FilterThenEmptyDistance | Past::EmptyDistanceFirst
        );
        block.finish(!keeps, true)
    }
}

/// M0: `aaa` when it declares 3, nothing when it declares 0, then the
/// block under test and its last block.
fn first(past: Past, declared: u64) -> (Vec<u8>, u64) {
    let mut packed = Vec::new();
    if declared > 0 {
        let mut head = BlockBuilder::default();
        head.literals(b"aaa");
        packed.extend(head.finish(true, false));
    }
    packed.extend(past.block());
    packed.extend(past.last());
    (packed, declared)
}

fn leaning() -> (Vec<u8>, u64) {
    let mut block = BlockBuilder::default();
    block.literals(b"xy");
    (block.finish(false, true), 2)
}

/// The decode arms, each a fresh decoder set up to take it.
#[derive(Clone, Copy, Debug)]
enum Arm {
    Serial,
    #[cfg(feature = "parallel")]
    OneThread,
    #[cfg(feature = "parallel")]
    Waves,
    #[cfg(feature = "parallel")]
    Piped,
    #[cfg(feature = "parallel")]
    Ahead,
}

fn arms() -> Vec<Arm> {
    let mut arms = vec![Arm::Serial];
    #[cfg(feature = "parallel")]
    arms.extend([Arm::OneThread, Arm::Waves, Arm::Piped, Arm::Ahead]);
    arms
}

fn decode(arm: Arm, chain: &[(Vec<u8>, u64)]) -> Vec<Result<Vec<u8>, String>> {
    let mut lz = Lz::new(1 << 17, &policy()).expect("window");
    match arm {
        Arm::Serial => lz.set_parallel(false),
        #[cfg(feature = "parallel")]
        Arm::OneThread => {
            lz.set_parallel(true);
            lz.set_tape_width(1);
        }
        #[cfg(feature = "parallel")]
        Arm::Waves | Arm::Piped => {
            lz.set_parallel(true);
            lz.set_tape_width(4);
            lz.set_tape_unit(Some(1));
            lz.set_wave_blocks(Some(4));
            lz.set_overlap(matches!(arm, Arm::Piped));
        }
        #[cfg(feature = "parallel")]
        Arm::Ahead => {
            lz.set_tape_width(2);
            lz.set_ahead_lanes(1);
            for (packed, unpacked) in chain {
                let _ = lz.offer_ahead(packed, *unpacked, 0);
            }
        }
    }
    chain
        .iter()
        .map(|(packed, unpacked)| {
            let mut sink: Vec<u8> = Vec::new();
            let mut source = SliceSource::new(packed);
            lz.member(&mut source, *unpacked, 0, &mut sink)
                .map(|()| sink)
                .map_err(|e| format!("{:?}", e.kind()))
        })
        .collect()
}

const EMPTY_TABLE: &str = "Corrupt(Rar5(EmptyTable))";

/// Every arm, every block shape, M0 declaring 3 bytes and declaring none:
/// M0 passes with its declared bytes, and M1 decodes under the kept set or
/// fails `EmptyTable` under a dropped one, as SPEC-H2 3.1 says of the
/// block and whatever arm decoded it.
#[test]
fn a_block_past_the_declared_end_gives_one_verdict_on_every_arm() {
    let mut wrong = Vec::new();
    for past in EVERY {
        for declared in [3u64, 0] {
            let chain = vec![first(past, declared), leaning()];
            let want: Vec<Result<Vec<u8>, String>> = vec![
                Ok(b"aaa"[..declared as usize].to_vec()),
                if past.drops() {
                    Err(EMPTY_TABLE.to_string())
                } else {
                    Ok(b"xy".to_vec())
                },
            ];
            for arm in arms() {
                let got = decode(arm, &chain);
                if got != want {
                    wrong.push(format!(
                        "{past:?}, M0 declares {declared}, {arm:?}: got {got:?}, want {want:?}"
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Makes the error kind a planted failure carries.
type MakeKind = fn() -> ErrorKind;

/// A packed source whose every fill fails with a fresh `kind`: a read
/// that failed, not bytes that are wrong.
struct FailingSource<'a> {
    inner: SliceSource<'a>,
    kind: MakeKind,
}

impl super::super::PackedSource for FailingSource<'_> {
    fn fill(&mut self, _want: usize) -> crate::Result<()> {
        Err(crate::Error::new((self.kind)()))
    }
    fn available(&self) -> &[u8] {
        self.inner.available()
    }
    fn advance(&mut self, n: usize) {
        self.inner.advance(n);
    }
    fn exhausted(&self) -> bool {
        self.inner.exhausted()
    }
}

/// A member that declares ZERO bytes still reads its blocks (SPEC-H2
/// 3.1), and a failure of that READ is not its blocks' failure: a source
/// that failed, a block buffer over a named budget or a cancel fails the
/// member as it would anywhere (SPEC-API 2.8), on every arm. Only the
/// stream's own `Corrupt` and `Truncated` are answered by dropping the
/// set with the member passing.
///
/// FAILS on the build before 11 Nov 2026, which dropped every error of
/// the zero byte member's walk and passed the member.
#[test]
fn a_zero_byte_member_whose_read_fails_fails_on_every_arm() {
    let mut block = BlockBuilder::default();
    block.literals(b"ab");
    let packed = block.finish(true, true);
    let kinds: [(&str, MakeKind); 3] = [
        ("Source", || {
            ErrorKind::Source(std::io::Error::other("planted"))
        }),
        ("LimitExceeded", || ErrorKind::LimitExceeded {
            resource: crate::error::Resource::BlockBuffer,
            needed: 2,
            limit: 1,
        }),
        ("Cancelled", || ErrorKind::Cancelled),
    ];
    for (name, kind) in kinds {
        for arm in arms() {
            let mut lz = Lz::new(1 << 17, &policy()).expect("window");
            lz.set_parallel(!matches!(arm, Arm::Serial));
            let mut sink: Vec<u8> = Vec::new();
            let mut source = FailingSource {
                inner: SliceSource::new(&packed),
                kind,
            };
            let got = lz
                .member(&mut source, 0, 0, &mut sink)
                .map_err(|e| format!("{:?}", e.kind()));
            assert!(
                matches!(&got, Err(e) if e.starts_with(name)),
                "{name}, {arm:?}: {got:?}"
            );
        }
    }
}
