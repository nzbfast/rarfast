//! THE SIXTEEN-CODE LITERAL PACKET (aarch64 and x86-64): the literal
//! batch's region reads the next sixteen eight bit fields of the payload at
//! once, tells which lead the stream as eight bit LITERAL codes, and
//! translates those to their literals with NEON table lookups on aarch64,
//! and on x86-64 with AVX2 byte shuffles where the CPU has AVX2, found at
//! run time (the `x86` module's note).
//!
//! Implemented from `specs/SPEC-H2-rarkit-rar5-lz.md` section 3.4 alone.
//!
//! **Why one interval tells a literal code.** Under 3.4's canonical
//! assignment codes are given out shorter first and, within one length, in
//! symbol order. So, read as eight bit values, every code shorter than
//! eight bits (padded on the right by whatever follows it) is below the
//! first eight bit code, every code longer than eight bits has an eight bit
//! prefix at or past the last eight bit code plus one, and the eight bit
//! codes themselves run from `first` upward, the literals (symbols 0 to
//! 255) first. The eight bit values in `[first, first + literals)` are
//! exactly the eight bit literal codes, which is what
//! `DecodeTable::serial_literal_interval` answers, and a field in it is the
//! code the scalar step would read there, eight bits long, a literal.
//!
//! **What a packet takes.** The fields from the reader's bit up to the
//! first one outside the interval: zero to sixteen codes, exactly the
//! codes the scalar step would take one by one before it met that field,
//! in the same order. The batch's region takes them, stands the reader on
//! the field that stopped the packet, and lets its scalar step read that
//! code, as the seven-lane pass hands over a code it cannot take. A
//! partial packet is the common case on media (codes of seven and nine bits
//! sit among the eight bit ones), so a packet never throws away the
//! literals it has found.
//!
//! **The `unsafe`.** Every NEON intrinsic is a `#[target_feature]` function,
//! callable only from `unsafe` here (a `#[target_feature]` caller cannot be
//! `#[inline(always)]`, and the packet must inline into the region's loop),
//! and the loads and the store take pointers. Two functions hold it, each
//! with `#[allow(unsafe_code)]` alone and one `unsafe` block, under the
//! crate's `deny(unsafe_code)`, as `output.rs`'s prefetch does: the table
//! load (`Packet::build`) and the packet itself ([`Packet::take`]). NEON is
//! part of the aarch64 baseline, so no feature test is needed.

#[cfg(target_arch = "x86_64")]
pub(crate) mod x86;
#[cfg(target_arch = "x86_64")]
pub(crate) use x86::{form, Packet, AVX2, NONE};

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    uint8x16_t, uint8x16x4_t, vcleq_u8, vdupq_n_s8, vdupq_n_u8, vget_lane_u64, vld1q_u8,
    vld1q_u8_x4, vorrq_u8, vqtbl4q_u8, vreinterpret_u64_u8, vreinterpretq_u16_u8, vshlq_u8,
    vshrn_n_u16, vst1q_u8, vsubq_u8,
};

#[cfg(any(target_arch = "aarch64", test))]
use super::super::lut_symbol;
use super::super::tables::DecodeTable;

/// The codes one packet reads.
pub(crate) const PACKET: usize = 16;

/// THE PACKET'S GATE: the most CONTROL MASS (`DecodeTable::control_mass`,
/// the share of the main code space the writer gave to matches, repeats
/// and filters, in units of `2^-15`) a table may have and still take
/// packets. The mass estimates how often a block's symbols are controls,
/// and so how short its literal runs are; where runs are a few literals
/// long a packet's chain of dependent steps costs more than the seven-lane
/// pass it replaces.
///
/// **1024, a 32nd of the code space**, from a ladder of match rates over
/// media-like bytes (eight byte values twice as likely as 200 others, 48
/// rare, and a short match one step in 10 to 160), counted against the
/// build before the packet at one worker on aarch64, 11 Nov 2026: cycles
/// 0.78 at a median mass of 224, 0.88 at 1056, 0.94 at 1440, 0.99 at 2080,
/// 1.01 at 2592 and 1.03 at 2848, where the wall, timed, was 8 percent
/// MORE; the counts understated the timed loss by about that ratio, which
/// puts the timed break-even near 1440. Media blocks sit far below it: 90 percent
/// at 192 or less, 99 percent at 448 or less; of 69,587 packet blocks of a
/// film and a television episode, 10 are past 1024.
pub(crate) const PACKET_MASS_MOST: u32 = 1024;

/// The payload bytes one packet reads: its sixteen fields straddle
/// seventeen bytes at any bit shift.
pub(crate) const PACKET_BYTES: usize = PACKET + 1;

/// One main table's eight bit literal codes, ready for packets: built once
/// for a region, held in registers through its loop.
#[cfg(target_arch = "aarch64")]
pub(crate) struct Packet {
    /// The literal of `first + d` at byte `d`, as four 64 byte tables.
    tables: [uint8x16x4_t; 4],
    /// `first`, in every lane.
    first: uint8x16_t,
    /// `literals - 1`, in every lane: a field `c` is a literal code when
    /// `c - first`, wrapping, is at most this.
    last: uint8x16_t,
}

/// The eight bit literal codes of `table`, as `(first, literals)`, where it
/// has any. A table whose eight bit shelf is empty, or holds no literal,
/// has none: its interval is empty, possibly at 256 (every code shorter),
/// and an empty interval narrowed to bytes would read as all of them.
#[inline]
pub(crate) fn literal_codes(table: &DecodeTable) -> Option<(u8, usize)> {
    let (first, end) = table.serial_literal_interval();
    if first < end && end <= 256 {
        Some((first as u8, (end - first) as usize))
    } else {
        None
    }
}

/// THE GATE, on both architectures: a table takes packets unless a
/// count's knob turned them off, its control mass is past
/// [`PACKET_MASS_MOST`], or it is of a bulk shape (single gap, full byte:
/// the region's bulk step takes those 256 codes a step).
#[inline]
pub(crate) fn admits(table: &DecodeTable) -> bool {
    !(knob_off()
        || table.control_mass() > PACKET_MASS_MOST
        || table.serial_single_gap().is_some()
        || table.serial_full_byte())
}

#[cfg(target_arch = "aarch64")]
impl Packet {
    /// The packet for `table`'s literal codes, or `None` where it has none,
    /// is of a bulk shape (single gap, full byte: the region's bulk step
    /// takes those) or has more control mass than [`PACKET_MASS_MOST`], or,
    /// under the `neon-literals-knob` feature, where
    /// `RARKIT_NEON_LITERALS=0` turns the packet off for a count's control
    /// arm). Some 260 table reads: asked once per region, not per code.
    #[inline]
    pub(crate) fn of(table: &DecodeTable) -> Option<Packet> {
        // The two bulk shapes take their codes 256 a step, packets none; a
        // table whose control mass is past the gate keeps the seven-lane
        // passes (`PACKET_MASS_MOST`). One field read, once a block.
        if !admits(table) {
            return None;
        }
        Packet::build(table)
    }

    /// The packet for `table`'s eight bit literal codes, where it has any,
    /// whatever the gate in [`Packet::of`] says: its body, and what the
    /// packet's own tests build from.
    #[allow(unsafe_code)]
    #[inline]
    fn build(table: &DecodeTable) -> Option<Packet> {
        let (first, literals) = literal_codes(table)?;
        let mut bytes = [0u8; 256];
        for (d, byte) in bytes.iter_mut().enumerate().take(literals) {
            // An eight bit code `c` fills the two lookup entries `c0` and
            // `c1` alike; the first carries its symbol.
            let entry = table.lut[2 * (usize::from(first) + d)];
            *byte = lut_symbol(entry) as u8;
        }
        // SAFETY: each load reads 64 bytes inside `bytes`, a 256 byte
        // array, at 0, 64, 128 and 192; the other intrinsics touch
        // registers only, and NEON is baseline on aarch64.
        unsafe {
            let at = bytes.as_ptr();
            Some(Packet {
                tables: [
                    vld1q_u8_x4(at),
                    vld1q_u8_x4(at.add(64)),
                    vld1q_u8_x4(at.add(128)),
                    vld1q_u8_x4(at.add(192)),
                ],
                first: vdupq_n_u8(first),
                last: vdupq_n_u8((literals - 1) as u8),
            })
        }
    }

    /// One packet: the sixteen eight bit fields that begin `shift` bits
    /// into `src` (`shift` below eight), the literals of the leading ones
    /// that are literal codes written to `out`, and how many those are.
    ///
    /// All sixteen bytes of `out` are written; only the first `count` are
    /// literals, and the caller keeps only those. A field is the low
    /// `8 - shift` bits of one byte followed by the high `shift` bits of
    /// the next, `(b[i] << shift) | (b[i + 1] >> (8 - shift))`, by NEON's
    /// shift by a signed count; a count of `shift - 8 = -8` gives zero for
    /// `shift == 0`, so no shift is a special case.
    #[allow(unsafe_code)]
    #[inline(always)]
    pub(crate) fn take(
        &self,
        src: &[u8; PACKET_BYTES],
        shift: u32,
        out: &mut [u8; PACKET],
    ) -> usize {
        debug_assert!(shift < 8);
        // SAFETY: the two loads read sixteen bytes at `src` and at
        // `src + 1`, both inside the seventeen bytes of `src`; the store
        // writes sixteen bytes to `out`, which has sixteen. Every other
        // intrinsic touches registers only, TBL included (an index past
        // its 64 bytes answers zero, it reads no memory), and NEON is
        // baseline on aarch64.
        unsafe {
            let high = vld1q_u8(src.as_ptr());
            let low = vld1q_u8(src.as_ptr().add(1));
            let codes = vorrq_u8(
                vshlq_u8(high, vdupq_n_s8(shift as i8)),
                vshlq_u8(low, vdupq_n_s8(shift as i8 - 8)),
            );
            let d = vsubq_u8(codes, self.first);
            let literal = vcleq_u8(d, self.last);
            // Four bits a lane, all ones where the field is a literal code:
            // the leading literal codes are the trailing ones over four.
            let mask = vget_lane_u64::<0>(vreinterpret_u64_u8(vshrn_n_u16::<4>(
                vreinterpretq_u16_u8(literal),
            )));
            let count = ((!mask).trailing_zeros() / 4) as usize;
            if count == 0 {
                return 0;
            }
            // `d` picks its literal from one of the four tables; the other
            // three answer zero, its index being past their 64 bytes.
            let quarter = vdupq_n_u8(64);
            let d1 = vsubq_u8(d, quarter);
            let d2 = vsubq_u8(d1, quarter);
            let d3 = vsubq_u8(d2, quarter);
            let bytes = vorrq_u8(
                vorrq_u8(
                    vqtbl4q_u8(self.tables[0], d),
                    vqtbl4q_u8(self.tables[1], d1),
                ),
                vorrq_u8(
                    vqtbl4q_u8(self.tables[2], d2),
                    vqtbl4q_u8(self.tables[3], d3),
                ),
            );
            vst1q_u8(out.as_mut_ptr(), bytes);
            count
        }
    }
}

/// Whether a count build turned the packet off (`RARKIT_NEON_LITERALS=0`
/// under the `neon-literals-knob` feature): the control arm, the seven-lane
/// passes alone, in the same binary. Read once; a shipped build always
/// takes packets.
#[inline(always)]
fn knob_off() -> bool {
    #[cfg(feature = "neon-literals-knob")]
    {
        static OFF: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *OFF.get_or_init(|| std::env::var_os("RARKIT_NEON_LITERALS").is_some_and(|v| v == "0"))
    }
    #[cfg(not(feature = "neon-literals-knob"))]
    false
}

#[cfg(test)]
thread_local! {
    /// Literal codes the region took by packet on this thread: lib tests
    /// only, so a test can tell its blocks reached the packet at all, or,
    /// with the packet forced off, that they did not.
    pub(crate) static TAKEN: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::super::bits::BitReader;
    use super::super::super::tables::{DecodeTable, Role, MAIN_SYMBOLS};
    use super::*;
    use crate::carry::c_lz::codec::rar50::HUFF_LUT_LITERAL_BIT;

    fn table(lengths: &[u8]) -> DecodeTable {
        let mut table = DecodeTable::default();
        table.build(lengths, Role::Main).expect("a sound list");
        table
    }

    /// What the scalar step reads at bit `at` of `data`: the symbol and the
    /// bits its code takes, by the table's own walk, or `None` where the
    /// bits are no code (an incomplete table's unassigned ones).
    fn scalar_symbol(table: &DecodeTable, data: &[u8], at: usize) -> Option<(usize, usize)> {
        let mut bits = BitReader::new(data, data.len() * 8);
        bits.seek(at);
        let symbol = table.decode(&mut bits).ok()?;
        Some((symbol, bits.position() - at))
    }

    /// One packet's take, of some form.
    type Take = Box<dyn Fn(&[u8; PACKET_BYTES], u32, &mut [u8; PACKET]) -> usize>;

    /// A plain model of a packet: the fields by shifts, the interval by
    /// [`literal_codes`], the literal by the lookup table's entry. Not the
    /// reference (the scalar walk is); it keeps every test below running
    /// on a CPU without a SIMD form.
    fn model(table: &DecodeTable) -> Option<Take> {
        let (first, literals) = literal_codes(table)?;
        let lut = table.lut.clone();
        Some(Box::new(move |src, shift, out| {
            let mut count = 0;
            for (i, byte) in out.iter_mut().enumerate() {
                let field = ((u16::from(src[i]) << 8 | u16::from(src[i + 1])) >> (8 - shift)) as u8;
                let d = usize::from(field.wrapping_sub(first));
                *byte = lut_symbol(lut[2 * ((usize::from(first) + d) & 0xff)]) as u8;
                if count == i && d < literals {
                    count += 1;
                }
            }
            count
        }))
    }

    /// A packet of every form this CPU has for `table`, built whatever
    /// the gate says, by name, the model first; none where `table` has no
    /// eight bit literal code.
    fn takers(table: &DecodeTable) -> Vec<(&'static str, Take)> {
        let mut out: Vec<(&'static str, Take)> = Vec::new();
        out.extend(model(table).map(|t| ("model", t)));
        #[cfg(target_arch = "aarch64")]
        if let Some(p) = Packet::build(table) {
            out.push(("neon", Box::new(move |s, h, o| p.take(s, h, o))));
        }
        #[cfg(target_arch = "x86_64")]
        {
            use super::x86::AVX2;
            if let Some(p) = Packet::<AVX2>::build(table) {
                out.push(("avx2", Box::new(move |s, h, o| p.take(s, h, o))));
            }
            if out.len() == 1 {
                eprintln!("SKIPPED x86 packet forms: this CPU has no AVX2");
            }
        }
        out
    }

    /// Whether `table` takes packets in the region: the gate and an eight
    /// bit literal code. Every form this CPU has answers the same from
    /// its own `Packet::of`, which this asserts.
    pub(crate) fn of(table: &DecodeTable) -> bool {
        let want = admits(table) && literal_codes(table).is_some();
        #[cfg(target_arch = "aarch64")]
        assert_eq!(Packet::of(table).is_some(), want);
        #[cfg(target_arch = "x86_64")]
        {
            use super::x86::{has, AVX2, NONE};
            assert!(Packet::<NONE>::of(table).is_none());
            assert_eq!(Packet::<AVX2>::of(table).is_some(), want && has(AVX2));
        }
        want
    }

    /// The packet's answer at bit `at` of `data`.
    fn packet_at(take: &Take, data: &[u8], at: usize) -> ([u8; PACKET], usize) {
        let src: &[u8; PACKET_BYTES] = data[at / 8..at / 8 + PACKET_BYTES]
            .try_into()
            .expect("seventeen bytes");
        let mut out = [0u8; PACKET];
        let count = take(src, (at % 8) as u32, &mut out);
        (out, count)
    }

    /// The literal codes the scalar walk reads from bit `at` before
    /// anything else, at most sixteen.
    fn scalar_run(table: &DecodeTable, data: &[u8], at: usize) -> Vec<u8> {
        let mut want = Vec::new();
        let mut here = at;
        while want.len() < PACKET {
            match scalar_symbol(table, data, here) {
                Some((symbol, 8)) if symbol < 256 => want.push(symbol as u8),
                _ => break,
            }
            here += 8;
        }
        want
    }

    /// Main code lengths of the media shape: most literals at eight, some
    /// at seven and nine, the controls longer, so codes on both sides of
    /// the eight bit interval exist. Complete or not by `seed`.
    fn media_lengths(seed: u64) -> Vec<u8> {
        let mut rng = rarkit_testdata::Seeded::new(seed);
        let mut main = vec![0u8; MAIN_SYMBOLS];
        // 8 at seven bits, 200 at eight, the rest of the literals at nine:
        // 8/128 + 200/256 = 0.84375, 48 nine bit literals 0.09375, so 16
        // nine bit codes are left for the controls at most.
        let mut order: Vec<usize> = (0..256).collect();
        for i in (1..256).rev() {
            order.swap(i, rng.below(i as u64 + 1) as usize);
        }
        for (rank, &symbol) in order.iter().enumerate() {
            main[symbol] = match rank {
                0..8 => 7,
                8..208 => 8,
                _ => 9,
            };
        }
        let controls = 4 + rng.below(12) as usize;
        main[256..256 + controls].fill(9);
        main
    }

    /// THE INTERVAL IS THE LOOKUP TABLE'S OWN ANSWER: on tables of many
    /// shapes, complete and incomplete, a field `c` is in the packet's
    /// interval exactly when the table's lookup entry for `c` is an eight
    /// bit literal, the test the seven-lane pass makes.
    #[test]
    fn the_interval_is_the_eight_bit_literal_entries_of_every_table() {
        let mut rng = rarkit_testdata::Seeded::new(0x7061_636b_6574_3136);
        let mut shapes: Vec<Vec<u8>> = (0..200).map(media_lengths).collect();
        for _ in 0..300 {
            // Random lists, kept under the code space by halving: lengths
            // from 1 to 15 over a random set of symbols.
            let mut main = vec![0u8; MAIN_SYMBOLS];
            let mut space = 0f64;
            for _ in 0..rng.below(400) {
                let symbol = rng.below(MAIN_SYMBOLS as u64) as usize;
                let length = 1 + rng.below(15) as u8;
                let share = 0.5f64.powi(i32::from(length));
                if main[symbol] == 0 && space + share <= 1.0 {
                    main[symbol] = length;
                    space += share;
                }
            }
            shapes.push(main);
        }
        let mut with = 0;
        for main in &shapes {
            let table = table(main);
            let interval = literal_codes(&table);
            for c in 0..256usize {
                let entry = table.lut[2 * c];
                let takes = entry & (HUFF_LUT_LITERAL_BIT | 0xff) == HUFF_LUT_LITERAL_BIT | 8;
                let inside = interval.is_some_and(|(first, literals)| {
                    (usize::from(first)..usize::from(first) + literals).contains(&c)
                });
                assert_eq!(inside, takes, "code {c} of {main:?}");
            }
            with += usize::from(interval.is_some());
        }
        assert!(with > 200, "only {with} tables with literal codes");
    }

    /// THE EMPTY SHELF: a table whose codes are all shorter than eight bits
    /// leaves its eight bit interval empty at 256, and one whose eight bit
    /// codes are all controls leaves it empty below; neither builds a
    /// packet (narrowed to bytes, `(256, 256)` would read as every code).
    #[test]
    fn a_table_without_eight_bit_literal_codes_has_no_packet() {
        let mut short = vec![0u8; MAIN_SYMBOLS];
        short[..128].fill(7);
        let short = table(&short);
        assert_eq!(short.serial_literal_interval(), (256, 256));
        assert!(takers(&short).is_empty());
        assert!(!of(&short));
        let mut controls = vec![0u8; MAIN_SYMBOLS];
        controls[..256].fill(9);
        controls[256..300].fill(8);
        let controls = table(&controls);
        let (first, end) = controls.serial_literal_interval();
        assert_eq!(first, end);
        assert!(takers(&controls).is_empty());
        assert!(!of(&controls));
        // One literal at eight bits is a packet, of one code.
        controls_with_one();
        // The two bulk shapes have no packet: the bulk step takes them.
        let mut full = vec![0u8; MAIN_SYMBOLS];
        full[..256].fill(8);
        assert!(!of(&table(&full)));
        let mut gap = full;
        gap[0x41] = 0;
        gap[256] = 9;
        gap[262] = 9;
        let gap = table(&gap);
        assert_eq!(gap.serial_single_gap(), Some(0x41));
        assert!(!of(&gap));
    }

    /// The eight bit literals of the region tests' media tables, and how
    /// many literals sit at seven bits before them: enough eights for the
    /// batch's gate (`batch::BATCH_GATE`, 240 on x86-64, 192 elsewhere).
    #[cfg(not(target_arch = "x86_64"))]
    pub(crate) const EIGHTS: usize = 200;
    #[cfg(not(target_arch = "x86_64"))]
    pub(crate) const SEVENS: usize = 8;
    #[cfg(target_arch = "x86_64")]
    pub(crate) const EIGHTS: usize = 242;
    #[cfg(target_arch = "x86_64")]
    pub(crate) const SEVENS: usize = 2;

    /// The eight bit literals of [`lengths_with_mass`], past the batch's
    /// gate; the rest of the 256 at ten bits.
    #[cfg(not(target_arch = "x86_64"))]
    pub(crate) const MASS_EIGHTS: usize = 200;
    #[cfg(target_arch = "x86_64")]
    pub(crate) const MASS_EIGHTS: usize = 240;

    /// Main code lengths with exactly `mass` control mass (units of
    /// `2^-15`): [`MASS_EIGHTS`] literals at eight bits, the rest at ten, and one
    /// control symbol from 262 up per set bit `b` of `mass`, of length
    /// `15 - b`, the largest first (so 262, the first fresh match slot,
    /// always has a code).
    pub(crate) fn lengths_with_mass(mass: u32) -> Vec<u8> {
        assert!((1..1 << 13).contains(&mass));
        let mut main = vec![0u8; MAIN_SYMBOLS];
        main[..MASS_EIGHTS].fill(8);
        main[MASS_EIGHTS..256].fill(10);
        let mut symbol = 262;
        for bit in (0..15).rev() {
            if mass & (1 << bit) != 0 {
                main[symbol] = 15 - bit as u8;
                symbol += 1;
            }
        }
        main
    }

    /// THE GATE'S BOUNDARY: a table with exactly [`PACKET_MASS_MOST`]
    /// control mass builds a packet, one with a unit more does not, and
    /// both are otherwise the same shape.
    #[test]
    fn the_gate_takes_a_table_at_its_mass_and_refuses_one_above() {
        let at = table(&lengths_with_mass(PACKET_MASS_MOST));
        assert_eq!(at.control_mass(), PACKET_MASS_MOST);
        assert!(of(&at), "at the gate");
        let above = table(&lengths_with_mass(PACKET_MASS_MOST + 1));
        assert_eq!(above.control_mass(), PACKET_MASS_MOST + 1);
        assert!(!of(&above), "one above the gate");
        for t in [&at, &above] {
            assert_eq!(literal_codes(t).map(|(_, n)| n), Some(MASS_EIGHTS));
        }
    }

    fn controls_with_one() {
        let mut main = vec![0u8; MAIN_SYMBOLS];
        main[..255].fill(9);
        main[255] = 8;
        main[256..300].fill(8);
        let table = table(&main);
        assert_eq!(literal_codes(&table).map(|(_, n)| n), Some(1));
        assert!(!takers(&table).is_empty());
    }

    /// THE ONE-LITERAL TABLE: one literal coded in eight bits among
    /// controls of eight and nine. Runs of that literal of every length
    /// 0 to 16, then a control, at every shift: each form takes the run
    /// and nothing past it.
    #[test]
    fn a_one_literal_table_takes_its_runs_and_stops() {
        let mut main = vec![0u8; MAIN_SYMBOLS];
        main[..255].fill(9);
        main[255] = 8;
        main[256..300].fill(8);
        let table = table(&main);
        for (name, take) in takers(&table) {
            for run in 0..=PACKET {
                for shift in 0..8 {
                    let mut symbols = vec![255usize; run];
                    symbols.push(262);
                    symbols.resize(PACKET + 1, 255);
                    let data = encode(&main, shift, &symbols);
                    let (out, count) = packet_at(&take, &data, shift);
                    assert_eq!(count, run, "{name} run {run} shift {shift}");
                    assert!(out[..count].iter().all(|&b| b == 255), "{name}");
                }
            }
        }
    }

    /// EVERY ALIGNMENT AND THE LAST BYTES OF A BUFFER: the seventeen bytes
    /// at each of 64 start addresses (every alignment of a cache line) and
    /// each the LAST seventeen of their allocation, at every shift, under
    /// media shaped tables: each form is the scalar walk, its count and
    /// its literals.
    #[test]
    fn the_packet_is_the_scalar_step_at_every_alignment_and_buffer_end() {
        let mut rng = rarkit_testdata::Seeded::new(0x616c_6967_6e65_6421);
        for seed in 0..6 {
            let main = media_lengths(2000 + seed);
            let table = table(&main);
            let takers = takers(&table);
            for offset in 0..64 {
                // A run of eight bit literals, so packets take codes and
                // stop at every place over the offsets.
                let eights: Vec<usize> = (0..256).filter(|&s| main[s] == 8).collect();
                let mut symbols: Vec<usize> = (0..PACKET + 2)
                    .map(|_| eights[rng.below(eights.len() as u64) as usize])
                    .collect();
                symbols[offset % (PACKET + 1)] = (0..256).find(|&s| main[s] == 9).expect("a nine");
                for shift in 0..8 {
                    let coded = encode(&main, shift, &symbols);
                    let mut data = vec![0xa5u8; offset];
                    data.extend_from_slice(&coded[..PACKET_BYTES]);
                    // Exactly `offset + 17` bytes: the packet's source is
                    // the allocation's end.
                    let data = data.into_boxed_slice();
                    let at = 8 * offset + shift;
                    let mut whole = data.to_vec();
                    whole.extend_from_slice(&coded[PACKET_BYTES..]);
                    let want = scalar_run(&table, &whole, at);
                    for (name, take) in &takers {
                        let (out, count) = packet_at(take, &data, at);
                        assert_eq!(count, want.len(), "{name} offset {offset} shift {shift}");
                        assert_eq!(&out[..count], &want[..], "{name}");
                    }
                }
            }
        }
    }

    /// THE PACKET IS THE SCALAR STEP at every bit shift: over a payload of
    /// random bits, at every bit position from 0 to 8 * 40, under media
    /// shaped tables, the packet's count is the
    /// number of eight bit literal codes the scalar walk reads before
    /// anything else, and its first `count` bytes are their literals.
    #[test]
    fn the_packet_is_the_scalar_step_at_every_shift() {
        let mut rng = rarkit_testdata::Seeded::new(0x7368_6966_7473_2121);
        // The full-byte table is a bulk shape and has no packet of its
        // own; its interval is every byte, which the test builds directly.
        let mut lengths = Vec::new();
        lengths.extend((0..24).map(|seed| media_lengths(1000 + seed)));
        let mut counts = [0usize; PACKET + 1];
        for main in &lengths {
            let table = table(main);
            let takers = takers(&table);
            assert!(!takers.is_empty(), "eight bit literals");
            let data: Vec<u8> = (0..80).map(|_| rng.below(256) as u8).collect();
            for at in 0..8 * 40 {
                let want = scalar_run(&table, &data, at);
                for (name, take) in &takers {
                    let (out, count) = packet_at(take, &data, at);
                    assert_eq!(count, want.len(), "{name} bit {at}");
                    assert_eq!(&out[..count], &want[..], "{name} bit {at}");
                }
                counts[want.len()] += 1;
            }
        }
        // The media tables take packets whole now and then and stop at
        // every place.
        assert!(counts.iter().all(|&n| n > 0), "{counts:?}");
    }

    /// A PARTIAL PACKET STOPS AT EACH PLACE: sixteen eight bit literal codes
    /// with one code of each other kind put at every place 0 to 15 (a
    /// seven bit literal, below the interval; a nine bit literal and a
    /// control, above it), at every bit shift: the packet takes exactly
    /// the codes before it.
    #[test]
    fn a_partial_packet_stops_before_every_other_code_at_every_place() {
        let main = media_lengths(77);
        let table = table(&main);
        let takers = takers(&table);
        let of_length = |length: u8, from: usize| {
            (from..MAIN_SYMBOLS)
                .find(|&s| main[s] == length)
                .expect("a symbol")
        };
        let eights: Vec<usize> = (0..256).filter(|&s| main[s] == 8).collect();
        let stoppers = [of_length(7, 0), of_length(9, 0), of_length(9, 256)];
        for stopper in stoppers {
            for place in 0..PACKET {
                for shift in 0..8 {
                    let mut symbols: Vec<usize> = (0..PACKET)
                        .map(|i| eights[(i * 37 + place) % eights.len()])
                        .collect();
                    symbols[place] = stopper;
                    let data = encode(&main, shift, &symbols);
                    let want: Vec<u8> = symbols[..place].iter().map(|&s| s as u8).collect();
                    for (name, take) in &takers {
                        let (out, count) = packet_at(take, &data, shift);
                        assert_eq!(
                            count, place,
                            "{name} stopper {stopper} at {place}, shift {shift}"
                        );
                        assert_eq!(&out[..count], &want[..], "{name}");
                    }
                }
            }
        }
    }

    /// Bytes over a media-like alphabet: eight values twice as likely as
    /// 200 others, and 48 rare ones, so rar codes most literals in eight
    /// bits, some in seven and nine (neither bulk shape). On x86-64, whose
    /// batch gate wants 240 literals at eight bits, four values twice as
    /// likely as 244 others and 8 rare ones, with a long repeat now and
    /// then. `matchy` copies a
    /// short run from up to 4 KiB back about one step in ten instead, so
    /// literals come in runs of a few between matches and most blocks'
    /// tables still pass the batch's gate (at one in eight almost none do).
    const MATCHY: u64 = 10;
    pub(crate) fn media_bytes(seed: u64, len: usize, matchy: bool) -> Vec<u8> {
        let mut rng = rarkit_testdata::Seeded::new(seed);
        let mut out = Vec::with_capacity(len + 16);
        while out.len() < len {
            // On x86-64 a 16 KiB repeat every 64 KiB, so rar compresses
            // the near-flat alphabet rather than storing it; a handful of
            // long matches leave the literal tables as they were.
            #[cfg(target_arch = "x86_64")]
            if out.len() % (64 << 10) == 48 << 10 {
                let from = out.len() - (32 << 10);
                out.extend_from_within(from..from + (16 << 10));
                continue;
            }
            if matchy && out.len() > 4096 && rng.below(MATCHY) == 0 {
                let back = 1 + rng.below(4096) as usize;
                for _ in 0..3 + rng.below(10) {
                    out.push(out[out.len() - back]);
                }
                continue;
            }
            let pick = rng.below(512) as usize;
            #[cfg(not(target_arch = "x86_64"))]
            out.push(match pick {
                0..32 => (pick % 8) as u8,
                32..432 => 8 + ((pick - 32) / 2) as u8,
                _ => 208 + ((pick - 432) % 48) as u8,
            });
            #[cfg(target_arch = "x86_64")]
            out.push(match pick {
                0..16 => (pick % 4) as u8,
                16..504 => 4 + ((pick - 16) / 2) as u8,
                _ => 248 + (pick - 504) as u8,
            });
        }
        out.truncate(len);
        out
    }

    /// `members` (name, bytes) written by reference `rar` with `switches`
    /// into a fresh directory under the system's temporary one, and the
    /// archive's bytes; `None` where `rar` is not on PATH.
    pub(crate) fn rar_made(
        tag: &str,
        members: &[(&str, Vec<u8>)],
        switches: &[&str],
    ) -> Option<Vec<u8>> {
        use std::process::Command;
        if Command::new("rar").arg("-?").output().is_err() {
            return None;
        }
        let dir = std::env::temp_dir().join(format!("rarkit-packet-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a work directory");
        for (name, bytes) in members {
            std::fs::write(dir.join(name), bytes).expect("an input");
        }
        let archive = dir.join("set.rar");
        let made = Command::new("rar")
            .args(["a", "-ma5", "-ep", "-idq", "-y"])
            .args(switches)
            .arg(&archive)
            .args(members.iter().map(|(name, _)| dir.join(name)))
            .output()
            .expect("rar runs");
        assert!(made.status.success(), "rar {switches:?}: {made:?}");
        let bytes = std::fs::read(&archive).expect("the archive");
        let _ = std::fs::remove_dir_all(&dir);
        Some(bytes)
    }

    /// `symbols` under the canonical codes of `lengths` (SPEC-H2 3.4:
    /// shorter first, symbol order within a length, the running value
    /// doubled a bit at a time), after `shift` zero bits, then 64 bits of
    /// filler so a packet's seventeen bytes are there.
    fn encode(lengths: &[u8], shift: usize, symbols: &[usize]) -> Vec<u8> {
        let mut codes = vec![0u32; lengths.len()];
        let mut next = 0u32;
        for length in 1..=15u8 {
            next <<= 1;
            for (symbol, _) in lengths.iter().enumerate().filter(|&(_, &l)| l == length) {
                codes[symbol] = next;
                next += 1;
            }
        }
        let mut bits: Vec<bool> = vec![false; shift];
        let mut put = |value: u32, width: u32| {
            for step in (0..width).rev() {
                bits.push((value >> step) & 1 == 1);
            }
        };
        for &symbol in symbols {
            put(codes[symbol], u32::from(lengths[symbol]));
        }
        put(0x5a5a_a5a5, 32);
        put(0x3c3c_c3c3, 32);
        bits.chunks(8)
            .map(|byte| {
                byte.iter()
                    .enumerate()
                    .fold(0u8, |acc, (i, &bit)| acc | (u8::from(bit) << (7 - i)))
            })
            .collect()
    }
}
