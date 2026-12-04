//! A PPM copy token is written WHOLE, past the bytes a caller still needs
//! (spec I 3.3, "A copy past the declared size", restated 8 Oct 2026): a
//! code 4 or 5 whose length exceeds what remains is applied to the window
//! whole, and the caller takes its output from the part before. So a
//! decode capped at `cap` bytes ends up to one token past it, and no
//! further: the longest token is code 4's copy of 255 + 32 bytes.
//!
//! `crates/rarkit/fuzz:ppm_block` asserted `produced <= cap`, which was
//! the rule before 8 Oct 2026, and stopped on this 38 byte input on 14 Nov
//! 2026 (`fuzz/findings-14nov/ppm-copy-past-the-cap.ppm-block`); the
//! target now asserts the bound below.
//!
//! Width and memory: one thread, a 1 MiB model.
#![cfg(feature = "bench-internals")]

use rarkit::internals::ppmd::fuzz_ppm_block;

/// The longest copy, which is the longest token: escape code 4's, a
/// length byte plus 32. Only a copy can pass the cap; a literal cannot.
const LONGEST_COPY: u64 = 255 + 32;

#[test]
fn a_copy_token_passes_the_cap_by_at_most_one_token() {
    let input = include_bytes!("../../../fuzz/findings-14nov/ppm-copy-past-the-cap.ppm-block");
    let cap = 1u64 << 20;
    let run = fuzz_ppm_block(input, cap);
    assert!(
        run.produced > cap,
        "the last copy passed the cap: {}",
        run.produced
    );
    assert!(
        run.produced <= cap + LONGEST_COPY,
        "{} bytes for a cap of {cap}",
        run.produced
    );
}
