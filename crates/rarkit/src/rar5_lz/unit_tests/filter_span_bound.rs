//! A kept filter span is judged against `W = max(D, 256 KiB)`, D being
//! the member's DECLARED dictionary, and not against the window the
//! decoder caps its reach to (SPEC-H2 3.6, "Long records" rule 3, and the
//! limits table's row "filter offset, length").
//!
//! The extract driver builds a non solid member's decoder with its reach
//! cut to what the member can produce, so a member shorter than its
//! dictionary gets a window shorter than D. The span bound was taken from
//! that window, and a span as long as the member, shorter than `W` but not
//! shorter than the window, failed `FilterRange` where 3.6 keeps it.
//!
//! Each row is a member of `L` zero bytes whose first record is a one
//! channel delta over all of it, decoded through a decoder built as the
//! driver builds one (reach = the member's size) and through one built at
//! the full dictionary, on the serial and the tape arm: `W - 1` passes,
//! `W` is `FilterRange`, and the arms agree.
//!
//! Pool width and memory: the calling thread, or the decoder's own scoped
//! lanes at the default width; a window of at most 4 MiB, and inputs and
//! outputs of at most 4 MiB.

use super::super::ladders::{length_from_slot, LENGTH_SLOT_EXTRA_BITS};
use super::super::{Rar5Lz, SliceSource};
use super::{distance_slot, fault_of, policy, BlockBuilder};
use crate::Rar5Fault;

/// The smallest `W`, restated from section 3.6 rather than imported.
const FLOOR: u64 = 256 << 10;

fn length_slot(length: usize) -> (usize, u32) {
    (0..LENGTH_SLOT_EXTRA_BITS.len())
        .find_map(|slot| {
            let base = length_from_slot(slot, 0);
            let span = 1usize << LENGTH_SLOT_EXTRA_BITS[slot];
            (length >= base && length < base + span).then(|| (slot, (length - base) as u32))
        })
        .expect("a length the ladder reaches")
}

/// `total` zero bytes, with a one channel delta record over the first
/// `span` of them read before any byte: a literal, then matches at
/// distance 1.
fn member(span: u32, total: usize) -> Vec<u8> {
    const STEP: usize = 4096;
    let mut block = BlockBuilder::default();
    block.filter(0, span, 0, 1);
    block.literal(0);
    let mut left = total - 1;
    let (dslot, dextra) = distance_slot(1);
    let mut first = true;
    while left >= STEP {
        if first {
            let (lslot, lextra) = length_slot(STEP);
            block.fresh(lslot, lextra, dslot, dextra);
            first = false;
        } else {
            block.repeat_last();
        }
        left -= STEP;
    }
    if left >= 2 {
        let (lslot, lextra) = length_slot(left);
        block.fresh(lslot, lextra, dslot, dextra);
    } else if left == 1 {
        block.literal(0);
    }
    block.finish(true, true)
}

fn run(
    dictionary: u64,
    reach: u64,
    parallel: bool,
    packed: &[u8],
    declared: u64,
) -> (Option<Rar5Fault>, u64) {
    let mut lz = Rar5Lz::with_reach(dictionary, reach, &policy()).expect("window");
    lz.set_parallel(parallel);
    let mut sink: Vec<u8> = Vec::new();
    let mut source = SliceSource::new(packed);
    let fault = lz
        .member(&mut source, declared, 0, &mut sink)
        .err()
        .map(fault_of);
    assert!(sink.iter().all(|&b| b == 0), "a delta over zeros is zeros");
    (fault, sink.len() as u64)
}

#[test]
fn a_kept_span_is_judged_against_the_declared_dictionary_not_the_window() {
    for dictionary in [128u64 << 10, 256 << 10, 1 << 20, 4 << 20] {
        let bound = dictionary.max(FLOOR);
        for (length, want) in [(bound - 1, None), (bound, Some(Rar5Fault::FilterRange))] {
            let packed = member(length as u32, length as usize);
            for reach in [length, dictionary] {
                let mut answers = Vec::new();
                for parallel in [false, true] {
                    let (fault, produced) = run(dictionary, reach, parallel, &packed, length);
                    assert_eq!(
                        fault, want,
                        "D {dictionary}, span {length}, reach {reach}, parallel {parallel}"
                    );
                    if want.is_none() {
                        assert_eq!(produced, length, "D {dictionary}, span {length}");
                    }
                    answers.push((fault, produced));
                }
                assert_eq!(
                    answers[0], answers[1],
                    "D {dictionary}, span {length}, reach {reach}: the serial and tape arms differ"
                );
            }
        }
    }
}
