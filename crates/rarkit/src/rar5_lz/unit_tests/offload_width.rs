//! AT A WIDTH OF ONE NO FILTER TRANSFORM LEAVES THE CALLER'S THREAD
//! (SPEC-API 8.4.2, "`workers = 1` is ONE core": the one decode lane is
//! the caller's own thread, which decodes, applies and writes).
//!
//! A member of delta filtered spans decoded on the tape path hands its
//! transforms to a pool task in batches (`filters::Offload`). At a width
//! of 4 that is in contract (8.3: the engine may run work on the ambient
//! pool), and the control below shows it is taken there. At a width of one
//! it is not.
//!
//! FAILS on the build before 11 Nov 2026, which armed the offload on
//! every tape walk whatever the width, so `-mt1` sealed a batch for the
//! pool on every drain that completed a span.
//!
//! Pool width and memory: the calling thread, or the decoder's own scoped
//! lanes at a width of 4; one 1 MiB window and a member of 4 MiB,
//! several of the ring's drains long: only a drain BEFORE the last one
//! hands its transforms away.

use super::*;

/// One member: blocks of 4 KiB of literals, each opening with a delta
/// record over its own 4 KiB.
fn filtered_member() -> (Vec<u8>, Vec<u8>) {
    let mut packed = Vec::new();
    let mut text = Vec::new();
    let blocks = 1024;
    for index in 0..blocks {
        let mut block = BlockBuilder::default();
        block.filter(0, 4096, 0, 1);
        let run: Vec<u8> = (0..4096u32)
            .map(|i| (i.wrapping_mul(31).wrapping_add(index * 7) & 0xff) as u8)
            .collect();
        block.literals(&run);
        text.extend_from_slice(&run);
        packed.extend(block.finish(index == 0, index + 1 == blocks));
    }
    (packed, text)
}

fn decode_at(width: usize) -> (Vec<u8>, u64) {
    let (packed, _) = filtered_member();
    let mut lz = Lz::new(1 << 20, &policy()).expect("window");
    lz.set_parallel(true);
    lz.set_tape_width(width);
    if width > 1 {
        lz.set_tape_unit(Some(1));
        lz.set_overlap(false);
    }
    let mut sink: Vec<u8> = Vec::new();
    let mut source = SliceSource::new(&packed);
    lz.member(&mut source, 4 << 20, 0, &mut sink)
        .expect("the member decodes");
    (sink, lz.filter_batches_sealed())
}

#[cfg(feature = "bench-internals")]
#[test]
fn a_width_of_one_hands_no_filter_transform_to_the_pool() {
    let (one, sealed_one) = decode_at(1);
    let (four, sealed_four) = decode_at(4);
    assert!(one == four, "the two widths decode different bytes");
    assert!(
        sealed_four > 0,
        "the control: at a width of 4 the offload was not taken, so this tests nothing"
    );
    assert_eq!(
        sealed_one, 0,
        "a width of one handed {sealed_one} batches of transforms to the pool"
    );
}
