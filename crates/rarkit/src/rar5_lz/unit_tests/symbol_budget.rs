//! THE SYMBOL PASS'S MEMORY BOUNDS: one
//! block's symbols stay under `MAX_GATHER` on every operation, a repeat of
//! the last length included; a lane's symbol buffers stay under
//! `SYMBOL_BYTES_PER_LANE`; and neither bound moves a byte. SPEC-H2 4.2:
//! what is held for a block read ahead is capped by a constant, and a block
//! that would exceed it is read in order instead.

use super::*;

/// A block of one literal, a fresh match of 4,097 bytes at distance one and
/// `repeats` repeats of the last length: one operation each, 4,097 bytes
/// each, the shape a 4,594 byte archive once used to reach a gigabyte.
fn repeat_bomb(repeats: usize) -> super::tape::BlockTape {
    use super::tape::{tape_kind, BlockTape, TapeOp};
    let mut tape = BlockTape {
        verbatim: vec![b'Q'; 1 + super::output::STRIDE_MAX],
        ..BlockTape::default()
    };
    tape.steps.push(TapeOp::lits(1));
    tape.steps.push(TapeOp::new(tape_kind::MATCH, 4097, 1));
    for _ in 0..repeats {
        tape.steps.push(TapeOp::new(tape_kind::REP_LAST, 0, 0));
    }
    tape
}

/// Both lane forms refuse a block whose repeats of the last length carry
/// its suffix past `MAX_GATHER` (4 Mi symbols), and neither grows its
/// buffer past that bound and a stride on the way. On main the first form
/// gathered it whole, its buffer doubled by every repeat that did not fit.
#[cfg(feature = "parallel")]
#[test]
fn a_repeat_of_the_last_length_cannot_carry_a_block_past_its_symbol_bound() {
    use super::symbols::Symbols;
    // 1 + 1,100 * 4,097 symbols past the split: over 4 Mi.
    let tape = repeat_bomb(1_099);
    let bound = (4usize << 20) + super::output::STRIDE;
    let ops = tape.steps.len();
    // The symbols at the bound, every end, a prefix of the whole block.
    let most = bound * 4
        + ops * (4 + std::mem::size_of::<super::tape::TapeOp>())
        + tape.verbatim.len()
        + 64;
    for lean in [false, true] {
        let mut built = Symbols::default();
        if lean {
            built.build_lean(&tape, 128 << 10);
        } else {
            built.build(&tape, 128 << 10);
        }
        assert!(
            built.fields().is_none(),
            "lean {lean}: a suffix past the bound was gathered"
        );
        assert!(
            built.footprint() <= most,
            "lean {lean}: {} bytes held for one block, over {most}",
            built.footprint()
        );
    }
    // Just under the bound it is gathered, by both forms alike.
    let tape = repeat_bomb(1_000);
    let mut first = Symbols::default();
    let mut lean = Symbols::default();
    first.build(&tape, 128 << 10);
    lean.build_lean(&tape, 128 << 10);
    assert!(
        first.fields().is_some(),
        "a suffix under the bound is gathered"
    );
    assert!(first.fields() == lean.fields());
}

/// `build_within` keeps a FRESH build inside its room, at every room from
/// nothing to more than a block needs, and when it gathers it makes exactly
/// the unbounded build's symbols; a REUSED build, holding what earlier
/// blocks left, never holds more than its room either.
#[cfg(feature = "parallel")]
#[test]
fn a_build_within_a_room_holds_no_more_and_changes_no_symbol() {
    use super::symbols::Symbols;
    let mut reused = Symbols::default();
    let (mut gathered, mut refused) = (0u64, 0u64);
    for seed in 0..300u64 {
        let case = symbol_case(seed);
        let declared = case.declared as usize;
        let mut whole = Symbols::default();
        whole.build(&case.tape, declared);
        for room in [0usize, 4 << 10, 64 << 10, 256 << 10, 1 << 20, 64 << 20] {
            for lean in [false, true] {
                let mut fresh = Symbols::default();
                fresh.build_within(&case.tape, declared, lean, room, usize::MAX);
                assert!(
                    fresh.footprint() <= room,
                    "case {seed} room {room} lean {lean}: {} bytes held",
                    fresh.footprint()
                );
                if fresh.fields().is_some() {
                    gathered += 1;
                    assert!(
                        fresh.fields() == whole.fields(),
                        "case {seed} room {room} lean {lean}: other symbols"
                    );
                } else {
                    refused += 1;
                }
                reused.build_within(&case.tape, declared, lean, room, usize::MAX);
                assert!(
                    reused.footprint() <= room,
                    "case {seed} room {room}: reused over its room"
                );
                if reused.fields().is_some() {
                    assert!(reused.fields() == whole.fields());
                }
            }
        }
    }
    assert!(
        gathered > 500 && refused > 500,
        "{gathered} gathered, {refused} refused"
    );
}

/// A REAL MEMBER of blocks each gathered alone but over a lane's budget
/// three together (about 3.3 MiB of symbols a block, under the 1 MiB ring
/// in symbols, against 8 MiB a lane), decoded on
/// the lanes: no lane ever holds more than `SYMBOL_BYTES_PER_LANE`, some
/// blocks are still gathered, and the bytes are the serial decode's.
///
/// The lanes are the TEST'S, three on any host: the machine's figure is
/// its cores less one, one lane on a host of two (a hosted Windows
/// runner), and one lane decodes without the pipeline the pass runs in,
/// so no block could be gathered there and the test would prove nothing.
#[cfg(feature = "parallel")]
#[test]
fn a_member_of_symbol_heavy_blocks_keeps_every_lane_under_its_budget() {
    use super::ladders::length_from_slot;
    use super::symbols::{LANE_PEAK, SYMBOL_BYTES_PER_LANE};
    use std::sync::atomic::Ordering;
    let length = length_from_slot(43, 511);
    let repeats = 200usize;
    let blocks = 24usize;
    let mut packed = Vec::new();
    for at in 0..blocks {
        let mut block = BlockBuilder::default();
        block.literal(b'Q');
        block.fresh(43, 511, 0, 0);
        for _ in 0..repeats {
            block.repeat_last();
        }
        packed.extend_from_slice(&block.finish(at == 0, at + 1 == blocks));
    }
    let unpacked = (blocks * (1 + (1 + repeats) * length)) as u64;
    let decode = |parallel: bool| {
        let mut lz = Lz::new(128 << 10, &policy()).unwrap();
        lz.set_parallel(parallel);
        lz.set_tape_width(3);
        let mut sink: Vec<u8> = Vec::new();
        let mut source = SliceSource::new(&packed);
        lz.member(&mut source, unpacked, 0, &mut sink)
            .expect("the member decodes");
        sink
    };
    let serial = decode(false);
    assert_eq!(serial.len() as u64, unpacked);
    assert!(serial.iter().all(|&b| b == b'Q'));
    let before = super::symbols::GATHERED.with(|g| g.get());
    super::tape::set_test_host(Some(3));
    let lanes = decode(true);
    super::tape::set_test_host(None);
    let gathered = super::symbols::GATHERED.with(|g| g.get()) - before;
    assert!(
        lanes == serial,
        "the lanes' bytes differ from the serial decode"
    );
    assert!(
        gathered > 0,
        "no block was gathered: the test proves nothing"
    );
    let peak = LANE_PEAK.load(Ordering::Relaxed) as u64;
    assert!(
        peak <= SYMBOL_BYTES_PER_LANE,
        "a lane held {peak} bytes of symbols, over {SYMBOL_BYTES_PER_LANE}"
    );
    eprintln!("{gathered} of {blocks} blocks gathered; lane peak {peak} bytes");
}

/// The pass takes no dictionary whose names could reach the literal tag,
/// whatever ring a solid chain left: a name of 2 GiB would read back as a
/// literal byte. Every dictionary it took before still fits.
#[test]
fn no_dictionary_whose_names_reach_the_literal_tag_is_taken() {
    use super::symbols::fits;
    assert!(fits(128 << 10, 1 << 20));
    assert!(fits(512 << 10, 1 << 20));
    assert!(!fits(1 << 20, 1 << 20));
    assert!(fits((1 << 31) - 1, usize::MAX));
    assert!(!fits(1 << 31, usize::MAX));
    assert!(!fits(usize::MAX, usize::MAX));
}

/// A lane the pass may run on is priced with its symbol buffers: a stated
/// limit pays for fewer such lanes, and a member the pass cannot take is
/// priced as before.
#[cfg(feature = "parallel")]
#[test]
fn a_lane_the_pass_may_run_on_is_priced_with_its_symbol_buffers() {
    use super::symbols::SYMBOL_BYTES_PER_LANE;
    use super::tape::{lane_price, lanes_within_budget, lanes_within_price, TAPE_BYTES_PER_LANE};
    const MIB: u64 = 1 << 20;
    assert_eq!(lane_price(false), TAPE_BYTES_PER_LANE);
    assert_eq!(
        lane_price(true),
        TAPE_BYTES_PER_LANE + SYMBOL_BYTES_PER_LANE
    );
    for limit in [16 * MIB, 64 * MIB, 96 * MIB, 512 * MIB, 32 << 30] {
        assert_eq!(
            lanes_within_price(limit, lane_price(false)),
            lanes_within_budget(limit)
        );
        let lanes = lanes_within_price(limit, lane_price(true)) as u64;
        assert!(
            lanes == 1 || lanes * lane_price(true) <= limit,
            "{limit}: {lanes} lanes"
        );
    }
    assert_eq!(lanes_within_price(96 * MIB, lane_price(true)), 4);
}
