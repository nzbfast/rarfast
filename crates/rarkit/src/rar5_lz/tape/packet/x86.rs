//! THE PACKET ON x86-64: the same sixteen fields, the same interval and the
//! same leading run as the aarch64 packet (the parent module's note), with
//! the translation from a code to its literal done by AVX2 byte shuffles
//! where the CPU has AVX2, found at run time. A CPU without it has no
//! packet: [`form`] answers [`NONE`],
//! every `Packet::of` answers `None`, and the region runs without packets,
//! the path every x86-64 build ran before.
//!
//! Implemented from `specs/SPEC-H2-rarkit-rar5-lz.md` section 3.4 alone.
//!
//! **The fields and the interval need only SSE2**, part of the x86-64
//! baseline: the seventeen bytes are interleaved into sixteen big-endian
//! sixteen bit words `b[i] << 8 | b[i + 1]`, shifted right by `8 - shift`
//! and narrowed, which is the field of each place; `field - first`, as a
//! byte, is at most `literals - 1` exactly for a literal code (an unsigned
//! maximum and an equality, SSE2 having no unsigned byte compare), and a
//! byte mask's trailing ones are the leading literal codes.
//!
//! **The translation.** The literal of code `first + d` is byte `d` of a
//! 256 byte table.
//! - AVX2 ([`AVX2`]): a 32 byte row of the table in one ymm holds the
//!   16 byte chunks `2k` and `2k + 1`, one a lane. The sixteen `d`s go to
//!   both lanes, less 0 in the low lane and 16 in the high one; each row
//!   takes 32 more off. A lane whose value is now below 16 is in that
//!   lane's chunk: a saturating add of `0x70` keeps its low four bits and
//!   leaves bit 7 clear, and lifts every other value to bit 7 set, which a
//!   byte shuffle answers with zero. Eight rows, each a subtract, an add,
//!   a shuffle and an OR, then the two lanes ORed.
//!
//! An AVX-512 VBMI form (two `vpermi2b` permutes and a blend) was built
//! and timed beside this one and not kept: it retired fewer instructions
//! and no fewer cycles, and was no faster in wall at one worker.
//!
//! **The `unsafe`.** A packet of form `F` is a value of `Packet<F>`, which
//! only [`Packet::of`] makes, and only where [`form`] found every feature
//! `F` names on this CPU; that is the SAFETY of each call into a
//! `#[target_feature]` function here and of the region instances in
//! `batch.rs` compiled for the form. The loads and the store take pointers
//! into the packet's own arrays and the caller's fixed-size ones, sized
//! by their types. Each function with `unsafe` carries
//! `#[allow(unsafe_code)]` alone, under the crate's `deny(unsafe_code)`.

use std::arch::x86_64::{
    __m128i, _mm256_adds_epu8, _mm256_broadcastsi128_si256, _mm256_castsi256_si128,
    _mm256_extracti128_si256, _mm256_load_si256, _mm256_or_si256, _mm256_set1_epi8,
    _mm256_set_m128i, _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_sub_epi8, _mm_and_si128,
    _mm_cmpeq_epi8, _mm_cvtsi32_si128, _mm_loadu_si128, _mm_max_epu8, _mm_movemask_epi8,
    _mm_or_si128, _mm_packus_epi16, _mm_set1_epi16, _mm_set1_epi8, _mm_setzero_si128,
    _mm_srl_epi16, _mm_storeu_si128, _mm_sub_epi8, _mm_unpackhi_epi8, _mm_unpacklo_epi8,
};

use super::super::super::lut_symbol;
use super::super::super::tables::DecodeTable;
use super::{admits, literal_codes, PACKET, PACKET_BYTES};

/// No packet: the CPU has no AVX2 (or a count's knob turned the packet
/// off).
pub(crate) const NONE: u8 = 0;
/// The AVX2 form.
pub(crate) const AVX2: u8 = 1;

/// Whether this CPU has every feature form `f` names.
pub(super) fn has(f: u8) -> bool {
    match f {
        AVX2 => is_x86_feature_detected!("avx2"),
        _ => false,
    }
}

/// The form detection picks: AVX2 where the CPU has it, [`NONE`]
/// otherwise. Under the `x86-wide-knob` feature `RARKIT_X86_LITERALS`
/// (`off`, `avx2`) asks for one instead,
/// granted only where the CPU has it. Lib tests may force a form on their
/// own thread ([`tests::Forced`]), likewise granted only where the CPU
/// has it.
#[inline]
pub(crate) fn form() -> u8 {
    #[cfg(test)]
    if let Some(f) = tests::FORCED.get() {
        return if f == NONE || has(f) { f } else { NONE };
    }
    #[cfg(feature = "x86-wide-knob")]
    {
        static FORM: std::sync::OnceLock<u8> = std::sync::OnceLock::new();
        *FORM.get_or_init(|| {
            match std::env::var("RARKIT_X86_LITERALS")
                .unwrap_or_default()
                .as_str()
            {
                "off" => NONE,
                "avx2" if has(AVX2) => AVX2,
                _ => detect(),
            }
        })
    }
    #[cfg(not(feature = "x86-wide-knob"))]
    detect()
}

/// See [`form`]. `is_x86_feature_detected!` reads a cached word after its
/// first call, so asking once a block costs a load and a test or two.
#[inline]
fn detect() -> u8 {
    if has(AVX2) {
        AVX2
    } else {
        NONE
    }
}

/// The literal of code `first + d` at byte `d`, on a cache line's start.
#[repr(C, align(64))]
pub(crate) struct Table([u8; 256]);

/// One main table's eight bit literal codes, ready for packets of form
/// `F`: the literal of `first + d` at byte `d` of `table`, the rest zero.
/// Only [`Packet::of`] and [`Packet::build`] make one, and only where
/// this CPU has `F`'s features, so holding one is the proof the
/// `#[target_feature]` calls of [`Packet::take`] need.
pub(crate) struct Packet<const F: u8> {
    table: Table,
    /// `first`.
    first: u8,
    /// `literals - 1`: a field `c` is a literal code when `c - first`,
    /// wrapping, is at most this.
    last: u8,
}

impl<const F: u8> Packet<F> {
    /// The packet of form `F` for `table`'s literal codes, under the same
    /// gate as on aarch64 (`super::admits`), or `None` where the gate
    /// refuses, the table has no eight bit literal code, or this CPU lacks
    /// `F`'s features.
    #[inline]
    pub(crate) fn of(table: &DecodeTable) -> Option<Self> {
        if !admits(table) {
            return None;
        }
        Self::build(table)
    }

    /// The packet for `table`'s eight bit literal codes whatever the gate
    /// says, or `None` where it has none or this CPU lacks `F`'s features:
    /// what the packet's own tests build from.
    #[inline]
    pub(crate) fn build(table: &DecodeTable) -> Option<Self> {
        if !has(F) {
            return None;
        }
        let (first, literals) = literal_codes(table)?;
        let mut packet = Packet {
            table: Table([0u8; 256]),
            first,
            last: (literals - 1) as u8,
        };
        for (d, byte) in packet.table.0.iter_mut().enumerate().take(literals) {
            // As on aarch64: an eight bit code fills two lookup entries
            // alike; the first carries its symbol.
            let entry = table.lut[2 * (usize::from(first) + d)];
            *byte = lut_symbol(entry) as u8;
        }
        Some(packet)
    }

    /// One packet, as the aarch64 `take`: the sixteen fields that begin
    /// `shift` bits into `src` (`shift` below eight), the literals of the
    /// leading literal codes written to `out`, and how many those are.
    /// All sixteen bytes of `out` are written; the caller keeps `count`.
    ///
    /// Inlined, the form's `#[target_feature]` body inlines in turn where
    /// the caller is compiled for the form (the region instances of
    /// `batch.rs`); a packet of form [`NONE`] takes nothing.
    #[allow(unsafe_code)]
    #[inline(always)]
    pub(crate) fn take(
        &self,
        src: &[u8; PACKET_BYTES],
        shift: u32,
        out: &mut [u8; PACKET],
    ) -> usize {
        debug_assert!(shift < 8);
        match F {
            // SAFETY: a `Packet<AVX2>` exists only where `has(AVX2)` was
            // true on this CPU (`Packet::build`, the only maker).
            AVX2 => unsafe { take_avx2(&self.table, self.first, self.last, src, shift, out) },
            _ => 0,
        }
    }
}

/// The fields of one packet and the length of its leading run of literal
/// codes, as `(d, count)`, `d` being each field less `first` (SSE2 only;
/// inlined into a form's body, whose features include it).
#[allow(unsafe_code)]
#[inline(always)]
fn fields(first: u8, last: u8, src: &[u8; PACKET_BYTES], shift: u32) -> (__m128i, usize) {
    // SAFETY: the two loads read sixteen bytes at `src` and `src + 1`,
    // both inside the seventeen of `src` (unaligned loads, any address);
    // every other intrinsic is SSE2, baseline on x86-64, on registers.
    unsafe {
        let high = _mm_loadu_si128(src.as_ptr().cast());
        let low = _mm_loadu_si128(src.as_ptr().add(1).cast());
        // Word `i` (little-endian) is `b[i] << 8 | b[i + 1]`.
        let words0 = _mm_unpacklo_epi8(low, high);
        let words1 = _mm_unpackhi_epi8(low, high);
        let by = _mm_cvtsi32_si128((8 - shift) as i32);
        let byte = _mm_set1_epi16(0xff);
        let codes = _mm_packus_epi16(
            _mm_and_si128(_mm_srl_epi16(words0, by), byte),
            _mm_and_si128(_mm_srl_epi16(words1, by), byte),
        );
        let d = _mm_sub_epi8(codes, _mm_set1_epi8(first as i8));
        let last = _mm_set1_epi8(last as i8);
        let literal = _mm_cmpeq_epi8(_mm_max_epu8(d, last), last);
        // Bits 16 up of the complement are set, so the count is at most
        // sixteen.
        let mask = _mm_movemask_epi8(literal) as u32;
        (d, (!mask).trailing_zeros() as usize)
    }
}

/// The AVX2 form of [`Packet::take`].
///
/// # Safety
/// The CPU has AVX2.
#[allow(unsafe_code)]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn take_avx2(
    table: &Table,
    first: u8,
    last: u8,
    src: &[u8; PACKET_BYTES],
    shift: u32,
    out: &mut [u8; PACKET],
) -> usize {
    let (d, count) = fields(first, last, src, shift);
    if count == 0 {
        return 0;
    }
    // SAFETY: each table load reads 32 bytes at `32 * row`, row below
    // eight, inside the 256 byte table, whose 64 byte alignment (`Table`'s)
    // covers the aligned load's 32; the store writes sixteen bytes
    // to `out`, which has sixteen; the rest is on registers, and the
    // caller's CPU has AVX2.
    unsafe {
        let at = table.0.as_ptr();
        let both = _mm256_broadcastsi128_si256(d);
        let mut x = _mm256_sub_epi8(
            both,
            _mm256_set_m128i(_mm_set1_epi8(16), _mm_setzero_si128()),
        );
        let step = _mm256_set1_epi8(32);
        let lift = _mm256_set1_epi8(0x70);
        let mut bytes = _mm256_setzero_si256();
        for row in 0..8 {
            let rows = _mm256_load_si256(at.add(32 * row).cast());
            bytes = _mm256_or_si256(bytes, _mm256_shuffle_epi8(rows, _mm256_adds_epu8(x, lift)));
            x = _mm256_sub_epi8(x, step);
        }
        let folded = _mm_or_si128(
            _mm256_castsi256_si128(bytes),
            _mm256_extracti128_si256::<1>(bytes),
        );
        _mm_storeu_si128(out.as_mut_ptr().cast(), folded);
    }
    count
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        /// The form [`form`] answers on this thread, where set.
        pub(crate) static FORCED: Cell<Option<u8>> = const { Cell::new(None) };
    }

    /// While held, [`form`] answers `f` on this thread (or [`NONE`] where
    /// the CPU lacks it).
    pub(crate) struct Forced;

    impl Forced {
        pub(crate) fn new(f: u8) -> Forced {
            FORCED.set(Some(f));
            Forced
        }
    }

    impl Drop for Forced {
        fn drop(&mut self) {
            FORCED.set(None);
        }
    }

    /// The forms this CPU has, each a test runs: [`NONE`] always first.
    pub(crate) fn forms() -> Vec<u8> {
        let mut out = vec![NONE];
        out.extend([AVX2].into_iter().filter(|&f| has(f)));
        if out.len() == 1 {
            eprintln!("SKIPPED x86 packet forms: this CPU has no AVX2");
        }
        out
    }

    /// A forced form is granted only where the CPU has it, and the scalar
    /// region (no packet) can always be forced.
    #[test]
    fn a_forced_form_is_granted_only_where_the_cpu_has_it() {
        for f in [NONE, AVX2] {
            let _forced = Forced::new(f);
            let got = form();
            assert!(got == f || (got == NONE && !has(f)), "asked {f}, got {got}");
        }
        assert_eq!(form(), detect());
    }
}
