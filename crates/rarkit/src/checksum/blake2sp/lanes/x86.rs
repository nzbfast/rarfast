//! BLAKE2sp's eight leaves in the eight 32-bit lanes of ONE ymm register,
//! on x86-64 with AVX2, and with AVX-512VL's rotates where the CPU has them.
//!
//! The observation is the parent module's: a whole 512-byte group gives
//! every leaf one block at the same counter and none of them its last, so
//! the eight compressions differ only in state and message and the round is
//! the scalar round with every word eight wide. A zmm would hold sixteen
//! lanes, and BLAKE2sp has eight leaves, so 512 bits is not a form here;
//! what AVX-512VL adds at ymm width is a one-instruction rotate (`vprord`)
//! where AVX2 spends three for the rotates by 12 and 7 (two shifts and an
//! OR) and a `vpshufb` for 16 and 8, and a three-way XOR (`vpternlogd`) for
//! folding the working words back into the state. The AVX2 form is kept as
//! the same-width control and as the arm for a CPU without AVX-512.
//!
//! The message enters by an 8x8 dword transpose of each half block (eight
//! leaves' 32 bytes): sixteen loads, thirty-two unpacks and sixteen
//! 128-bit permutes per group, against ten rounds of eight `g`s.
//!
//! Only whole groups come here. Every leaf's final block and the root go
//! through the parent's scalar `compress`, where the per-leaf flags are
//! cheap.
//!
//! **The unsafe code, counted (the terms of 28 Sep 2026:
//! a per-function `#[allow(unsafe_code)]` with a written
//! SAFETY argument beside each, intrinsics on registers and caller-bounded
//! slices only, run-time detection guarding every call, the crate's deny
//! kept everywhere else and no module-scope allow, the differential
//! against the replaced path permanent).** Two `unsafe fn`s exist to carry
//! their `#[target_feature]` lists (`absorb_avx2`, `absorb_avx512`), and
//! [`absorb`] is the ONE safe caller, guarded by the run-time detection of
//! every feature each lists; the `#[inline(always)]` helpers and the
//! rotate methods run only inlined into those two, which is the
//! precondition each of their SAFETY notes states. The instructions are
//! present: [`form`] answers a form only after `is_x86_feature_detected!`
//! found each of its features. The memory is in bounds: every load reads 32
//! bytes at `group + 64 * leaf + 32 * half` for a `leaf` below 8 inside one
//! whole group of `groups`, whose length the caller holds to whole groups;
//! the state loads and stores read and write the caller's `[[[u32; 8]; 4];
//! 2]`, which is 64 words, as eight rows of eight. The crate stays
//! `#![deny(unsafe_code)]` everywhere else.

use std::arch::x86_64::*;

use super::{BLOCK, GROUP, IV, LANES, SIGMA};

/// The forms this module can run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Form {
    /// Eight lanes of one ymm, AVX2 rotates, the round shared with the
    /// AVX-512VL form. Kept as that form's same-width control; detection
    /// never picks it, so without the knob nothing constructs it.
    #[cfg_attr(not(feature = "x86-wide-knob"), allow(dead_code))]
    Avx2,
    /// Eight lanes of one ymm, AVX2 only, laid out for a CPU that has no
    /// AVX-512: see [`absorb_avx2_bulk`].
    Avx2Bulk,
    /// Eight lanes of one ymm, AVX-512VL rotates and three-way XOR.
    Avx512,
}

impl Form {
    /// The smallest first batch, in bytes, of a stream this form is
    /// chosen for; under it the stream keeps the control's SIMD tree.
    ///
    /// The lane forms win per byte of bulk, but a stream's FINAL blocks
    /// and the root are package L's scalar compressions, which the control
    /// compresses several at once: a whole hash of 4 KiB cost 1.8x the
    /// control's on the bulk AVX2 form (Intel Core Ultra 9 386H) and 2.0x
    /// on the AVX-512VL form (AMD EPYC 9354P), 7 Nov 2026. The figure for
    /// each form is where its whole hashes stopped losing on those boxes.
    pub(crate) fn min_first_batch(self) -> usize {
        let measured = match self {
            Form::Avx2Bulk => 64 << 10,
            Form::Avx512 => 32 << 10,
            // The knob's control form, counted against nothing small.
            Form::Avx2 => 0,
        };
        knob_min_first_batch().unwrap_or(measured)
    }
}

/// The knob's `RARKIT_X86_B2SP_MIN` (bytes), where the feature is on, in
/// place of every form's measured figure.
fn knob_min_first_batch() -> Option<usize> {
    #[cfg(feature = "x86-wide-knob")]
    {
        use std::sync::OnceLock;
        static MIN: OnceLock<Option<usize>> = OnceLock::new();
        *MIN.get_or_init(|| {
            std::env::var("RARKIT_X86_B2SP_MIN")
                .ok()
                .and_then(|v| v.trim().parse().ok())
        })
    }
    #[cfg(not(feature = "x86-wide-knob"))]
    None
}

fn avx2_supported() -> bool {
    is_x86_feature_detected!("avx2")
}

fn avx512_supported() -> bool {
    is_x86_feature_detected!("avx2")
        && is_x86_feature_detected!("avx512f")
        && is_x86_feature_detected!("avx512vl")
}

/// Whether the CPU says it is Intel's (`GenuineIntel` in leaf 0).
fn intel() -> bool {
    let leaf = __cpuid(0);
    [leaf.ebx, leaf.edx, leaf.ecx] == [0x756E_6547, 0x4965_6E69, 0x6C65_746E]
}

/// The form detection picks: the AVX-512VL form where the CPU has it; the
/// bulk AVX2 form on an Intel CPU with AVX2 and no AVX-512, where it was
/// counted against the control; and otherwise NONE, so that every other
/// CPU (AMD without AVX-512 among them, not yet counted) keeps the
/// control's kernel (`blake2s_simd`).
fn detect() -> Option<Form> {
    if avx512_supported() {
        Some(Form::Avx512)
    } else if avx2_supported() && intel() {
        Some(Form::Avx2Bulk)
    } else {
        None
    }
}

/// The form to run, or `None` for the control's kernel: the knob's, where the
/// feature is on and `RARKIT_X86_B2SP` names a form the CPU has; the
/// detected one otherwise.
#[cfg(feature = "x86-wide-knob")]
pub(crate) fn form() -> Option<Form> {
    use std::sync::OnceLock;
    static FORM: OnceLock<Option<Form>> = OnceLock::new();
    *FORM.get_or_init(|| {
        let asked = std::env::var("RARKIT_X86_B2SP").unwrap_or_default();
        match asked.as_str() {
            "crate" => None,
            "avx2" if avx2_supported() => Some(Form::Avx2),
            "avx2bulk" if avx2_supported() => Some(Form::Avx2Bulk),
            "avx512" if avx512_supported() => Some(Form::Avx512),
            _ => detect(),
        }
    })
}

/// See the knob arm above.
#[cfg(not(feature = "x86-wide-knob"))]
pub(crate) fn form() -> Option<Form> {
    detect()
}

#[allow(unsafe_code)]
/// Advance all eight leaves through every whole group of `groups` from
/// `counter`, the bytes every leaf has compressed before this call.
///
/// The ONE safe caller of the kernels.
pub(crate) fn absorb(form: Form, halves: &mut [[[u32; 8]; LANES]; 2], groups: &[u8], counter: u64) {
    debug_assert!(groups.len().is_multiple_of(GROUP));
    // SAFETY: each kernel is unsafe to call only because its target
    // features must be present; `form` came from [`form`], which answers
    // `Avx2` only after `avx2_supported` found AVX2 and `Avx512` only after
    // `avx512_supported` found AVX2, AVX-512F and AVX-512VL, by run-time
    // detection. `groups` and `halves` are passed through unchanged and the
    // kernel bounds its reads and writes by their lengths.
    unsafe {
        match form {
            Form::Avx2 => absorb_avx2(halves, groups, counter),
            Form::Avx2Bulk => absorb_avx2_bulk(halves, groups, counter),
            Form::Avx512 => absorb_avx512(halves, groups, counter),
        }
    }
}

/// The rotates and the three-way XOR, in the two instruction sets.
trait Rot {
    unsafe fn ror16(x: __m256i) -> __m256i;
    unsafe fn ror12(x: __m256i) -> __m256i;
    unsafe fn ror8(x: __m256i) -> __m256i;
    unsafe fn ror7(x: __m256i) -> __m256i;
    unsafe fn xor3(a: __m256i, b: __m256i, c: __m256i) -> __m256i;
}

struct Avx2Rot;
struct Avx512Rot;

/// The byte permutations `ror16` and `ror8` are on a little-endian `u32`,
/// one 128-bit half of the table shown; `vpshufb` permutes within each
/// 128-bit lane, so the same 16 bytes serve both halves.
const ROR16: [i8; 32] = [
    2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14,
    15, 12, 13,
];
const ROR8: [i8; 32] = [
    1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12, 1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13,
    14, 15, 12,
];

impl Rot for Avx2Rot {
    #[allow(unsafe_code)]
    #[inline(always)]
    unsafe fn ror16(x: __m256i) -> __m256i {
        // SAFETY: AVX2, enabled by the caller's target feature; the table
        // load reads the module's own 32-byte constant.
        unsafe { _mm256_shuffle_epi8(x, _mm256_loadu_si256(ROR16.as_ptr().cast::<__m256i>())) }
    }
    #[allow(unsafe_code)]
    #[inline(always)]
    unsafe fn ror12(x: __m256i) -> __m256i {
        // SAFETY: as above.
        unsafe { _mm256_or_si256(_mm256_srli_epi32::<12>(x), _mm256_slli_epi32::<20>(x)) }
    }
    #[allow(unsafe_code)]
    #[inline(always)]
    unsafe fn ror8(x: __m256i) -> __m256i {
        // SAFETY: as above.
        unsafe { _mm256_shuffle_epi8(x, _mm256_loadu_si256(ROR8.as_ptr().cast::<__m256i>())) }
    }
    #[allow(unsafe_code)]
    #[inline(always)]
    unsafe fn ror7(x: __m256i) -> __m256i {
        // SAFETY: as above.
        unsafe { _mm256_or_si256(_mm256_srli_epi32::<7>(x), _mm256_slli_epi32::<25>(x)) }
    }
    #[allow(unsafe_code)]
    #[inline(always)]
    unsafe fn xor3(a: __m256i, b: __m256i, c: __m256i) -> __m256i {
        // SAFETY: as above.
        unsafe { _mm256_xor_si256(_mm256_xor_si256(a, b), c) }
    }
}

impl Rot for Avx512Rot {
    #[allow(unsafe_code)]
    #[inline(always)]
    unsafe fn ror16(x: __m256i) -> __m256i {
        // SAFETY: AVX-512F and AVX-512VL, enabled by the caller's target
        // feature.
        unsafe { _mm256_ror_epi32::<16>(x) }
    }
    #[allow(unsafe_code)]
    #[inline(always)]
    unsafe fn ror12(x: __m256i) -> __m256i {
        // SAFETY: as above.
        unsafe { _mm256_ror_epi32::<12>(x) }
    }
    #[allow(unsafe_code)]
    #[inline(always)]
    unsafe fn ror8(x: __m256i) -> __m256i {
        // SAFETY: as above.
        unsafe { _mm256_ror_epi32::<8>(x) }
    }
    #[allow(unsafe_code)]
    #[inline(always)]
    unsafe fn ror7(x: __m256i) -> __m256i {
        // SAFETY: as above.
        unsafe { _mm256_ror_epi32::<7>(x) }
    }
    #[allow(unsafe_code)]
    #[inline(always)]
    unsafe fn xor3(a: __m256i, b: __m256i, c: __m256i) -> __m256i {
        // SAFETY: as above; 0x96 is the three-way XOR.
        unsafe { _mm256_ternarylogic_epi32::<0x96>(a, b, c) }
    }
}

#[allow(unsafe_code)]
/// One `g` (RFC 7693 section 3.1) on eight lanes.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
unsafe fn g<R: Rot>(
    v: &mut [__m256i; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    x: __m256i,
    y: __m256i,
) {
    // SAFETY: AVX2 at least, enabled by the caller's target feature; every
    // index the callers pass is inside `v`.
    unsafe {
        v[a] = _mm256_add_epi32(_mm256_add_epi32(v[a], v[b]), x);
        v[d] = R::ror16(_mm256_xor_si256(v[d], v[a]));
        v[c] = _mm256_add_epi32(v[c], v[d]);
        v[b] = R::ror12(_mm256_xor_si256(v[b], v[c]));
        v[a] = _mm256_add_epi32(_mm256_add_epi32(v[a], v[b]), y);
        v[d] = R::ror8(_mm256_xor_si256(v[d], v[a]));
        v[c] = _mm256_add_epi32(v[c], v[d]);
        v[b] = R::ror7(_mm256_xor_si256(v[b], v[c]));
    }
}

#[allow(unsafe_code)]
/// Eight rows of eight dwords, transposed: `out[i]` lane `l` is `rows[l]`
/// lane `i`.
#[inline(always)]
unsafe fn transpose(rows: [__m256i; 8]) -> [__m256i; 8] {
    // SAFETY: AVX2, enabled by the caller's target feature; registers only.
    unsafe {
        let t0 = _mm256_unpacklo_epi32(rows[0], rows[1]);
        let t1 = _mm256_unpackhi_epi32(rows[0], rows[1]);
        let t2 = _mm256_unpacklo_epi32(rows[2], rows[3]);
        let t3 = _mm256_unpackhi_epi32(rows[2], rows[3]);
        let t4 = _mm256_unpacklo_epi32(rows[4], rows[5]);
        let t5 = _mm256_unpackhi_epi32(rows[4], rows[5]);
        let t6 = _mm256_unpacklo_epi32(rows[6], rows[7]);
        let t7 = _mm256_unpackhi_epi32(rows[6], rows[7]);
        let u0 = _mm256_unpacklo_epi64(t0, t2);
        let u1 = _mm256_unpackhi_epi64(t0, t2);
        let u2 = _mm256_unpacklo_epi64(t1, t3);
        let u3 = _mm256_unpackhi_epi64(t1, t3);
        let u4 = _mm256_unpacklo_epi64(t4, t6);
        let u5 = _mm256_unpackhi_epi64(t4, t6);
        let u6 = _mm256_unpacklo_epi64(t5, t7);
        let u7 = _mm256_unpackhi_epi64(t5, t7);
        [
            _mm256_permute2x128_si256::<0x20>(u0, u4),
            _mm256_permute2x128_si256::<0x20>(u1, u5),
            _mm256_permute2x128_si256::<0x20>(u2, u6),
            _mm256_permute2x128_si256::<0x20>(u3, u7),
            _mm256_permute2x128_si256::<0x31>(u0, u4),
            _mm256_permute2x128_si256::<0x31>(u1, u5),
            _mm256_permute2x128_si256::<0x31>(u2, u6),
            _mm256_permute2x128_si256::<0x31>(u3, u7),
        ]
    }
}

#[allow(unsafe_code)]
/// Eight 32-byte rows at `base + stride * l`, transposed.
#[inline(always)]
unsafe fn gather(base: *const u8, stride: usize) -> [__m256i; 8] {
    // SAFETY: AVX2; the caller holds `base + stride * 7 + 32` inside its
    // buffer.
    unsafe {
        let row = |l: usize| _mm256_loadu_si256(base.add(stride * l).cast::<__m256i>());
        transpose([
            row(0),
            row(1),
            row(2),
            row(3),
            row(4),
            row(5),
            row(6),
            row(7),
        ])
    }
}

#[allow(unsafe_code)]
/// The body both kernels share, inlined into each under its own features.
#[inline(always)]
unsafe fn absorb_body<R: Rot>(halves: &mut [[[u32; 8]; LANES]; 2], groups: &[u8], counter: u64) {
    // SAFETY: AVX2 at least, enabled by the caller's target feature.
    // `halves` is 64 words read and written as eight rows of eight at
    // `states + 32 * l`; every group load is inside one whole group, and
    // `as_chunks` yields only whole groups.
    unsafe {
        let states = halves.as_mut_ptr().cast::<u8>();
        let mut h = gather(states, 32);
        let mut counter = counter;
        let iv: [__m256i; 8] = std::array::from_fn(|i| _mm256_set1_epi32(IV[i] as i32));
        let (whole, _) = groups.as_chunks::<GROUP>();
        for group in whole {
            counter += BLOCK as u64;
            let low = gather(group.as_ptr(), BLOCK);
            let high = gather(group.as_ptr().add(32), BLOCK);
            let m: [__m256i; 16] =
                std::array::from_fn(|i| if i < 8 { low[i] } else { high[i - 8] });
            let mut v: [__m256i; 16] =
                std::array::from_fn(|i| if i < 8 { h[i] } else { iv[i - 8] });
            // Every lane is at the same counter and none is at its last
            // block, so the two flag words stay as they were.
            v[12] = _mm256_xor_si256(v[12], _mm256_set1_epi32(counter as i32));
            v[13] = _mm256_xor_si256(v[13], _mm256_set1_epi32((counter >> 32) as i32));
            macro_rules! round {
                ($r:expr) => {{
                    const S: [usize; 16] = SIGMA[$r];
                    g::<R>(&mut v, 0, 4, 8, 12, m[S[0]], m[S[1]]);
                    g::<R>(&mut v, 1, 5, 9, 13, m[S[2]], m[S[3]]);
                    g::<R>(&mut v, 2, 6, 10, 14, m[S[4]], m[S[5]]);
                    g::<R>(&mut v, 3, 7, 11, 15, m[S[6]], m[S[7]]);
                    g::<R>(&mut v, 0, 5, 10, 15, m[S[8]], m[S[9]]);
                    g::<R>(&mut v, 1, 6, 11, 12, m[S[10]], m[S[11]]);
                    g::<R>(&mut v, 2, 7, 8, 13, m[S[12]], m[S[13]]);
                    g::<R>(&mut v, 3, 4, 9, 14, m[S[14]], m[S[15]]);
                }};
            }
            round!(0);
            round!(1);
            round!(2);
            round!(3);
            round!(4);
            round!(5);
            round!(6);
            round!(7);
            round!(8);
            round!(9);
            for i in 0..8 {
                h[i] = R::xor3(h[i], v[i], v[i + 8]);
            }
        }
        let rows = transpose(h);
        for (l, row) in rows.iter().enumerate() {
            _mm256_storeu_si256(states.add(32 * l).cast::<__m256i>(), *row);
        }
    }
}

#[allow(unsafe_code)]
/// SAFETY (for callers): AVX2 must be present; `groups` whole groups.
#[target_feature(enable = "avx2")]
unsafe fn absorb_avx2(halves: &mut [[[u32; 8]; LANES]; 2], groups: &[u8], counter: u64) {
    // SAFETY: the body's precondition is this function's.
    unsafe { absorb_body::<Avx2Rot>(halves, groups, counter) }
}

#[allow(unsafe_code)]
/// SAFETY (for callers): AVX2, AVX-512F and AVX-512VL must be present;
/// `groups` whole groups.
#[target_feature(enable = "avx2,avx512f,avx512vl")]
unsafe fn absorb_avx512(halves: &mut [[[u32; 8]; LANES]; 2], groups: &[u8], counter: u64) {
    // SAFETY: the body's precondition is this function's.
    unsafe { absorb_body::<Avx512Rot>(halves, groups, counter) }
}

/// The bulk kernel's private scratch, in memory on purpose: one group's
/// sixteen message words word-major (`m[i]` lane `l` is leaf `l`'s word
/// `i`), the two byte tables of the rotates by 16 and 8, the eight
/// chaining values, and (in one measuring arrangement) a working vector
/// kept in memory. The message words and tables are read from here as
/// memory operands folded into the instructions that use them, so they
/// need not hold registers that the sixteen working vectors want. The
/// tables are a copy per `g` of a step, per column and diagonal half,
/// for the [`V_BARRIER`] arrangement, where each read is one load.
#[repr(C, align(32))]
struct Scratch {
    m: [__m256i; 16],
    tables: [[[__m256i; 4]; 2]; 2],
    h: [__m256i; 8],
    spill: __m256i,
}

/// The four column `g`s and the four diagonal `g`s, as `[a, b, c, d]`.
const COLUMNS: [[usize; 4]; 4] = [[0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15]];
const DIAGONALS: [[usize; 4]; 4] = [[0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14]];

/// MEASURING: the arrangements of the bulk kernel, as bits of its `V`;
/// the shipped kernel is `V` 0, which won on the Intel box (7 Nov 2026).
/// A `black_box` on the scratch pointer every round as well as every
/// group, so no round's loads merge with another's. It cost about 4
/// percent: the compiler then may not interleave one round's tail with
/// the next round's head.
pub(crate) const V_BARRIER: u32 = 1;
/// The four `g`s of a step as two pairs, each pair run to the end of its
/// half before the next.
pub(crate) const V_PAIRS: u32 = 2;
/// The rotate by 16 as two shifts and an OR, not a byte shuffle.
pub(crate) const V_SHIFT16: u32 = 4;
/// Working vector 15 kept in memory, read and written where it is used.
pub(crate) const V_SPILL: u32 = 8;
/// Each `g`'s half run to the end before the next `g`'s.
pub(crate) const V_SEQ: u32 = 16;
#[allow(unsafe_code)]
/// Half of four `g`s side by side (RFC 7693 section 3.1): `a += m + b`,
/// `d = (d ^ a) >>> R`, `c += d`, `b = (b ^ c) >>> (SR | 32 - SR)`, with
/// the byte rotate by `tables[table][half]` and the shift rotate by `SR`
/// and `SL`.
///
/// Four independent chains in one instruction stream, so each step's
/// latency hides under the other three. The message word goes into `a`
/// BEFORE the dependent `b`, so its load and add sit off the chain.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
unsafe fn half4<const V: u32, const SR: i32, const SL: i32>(
    v: &mut [__m256i; 16],
    g: [[usize; 4]; 4],
    scratch: *mut Scratch,
    x: [usize; 4],
    table: usize,
    half: usize,
) {
    // SAFETY: AVX2, enabled by the caller's target feature; every index is
    // below 16 by construction of the callers' tables, `x` names message
    // words below 16 and `table` is 0 or 1, so every access is inside the
    // caller's live, aligned `Scratch`.
    unsafe {
        let spill = &raw mut (*scratch).spill;
        let word = move |i: usize| _mm256_load_si256(&raw const (*scratch).m[i]);
        let rotate =
            move |k: usize| _mm256_load_si256(&raw const (*scratch).tables[table][half][k]);
        let step1 = |v: &mut [__m256i; 16], k: usize| {
            let [a, b, _, _] = g[k];
            v[a] = _mm256_add_epi32(_mm256_add_epi32(v[a], word(x[k])), v[b]);
        };
        let step2 = |v: &mut [__m256i; 16], k: usize| {
            let [a, _, _, d] = g[k];
            let old = if V & V_SPILL != 0 && d == 15 {
                std::ptr::read_volatile(spill)
            } else {
                v[d]
            };
            let t = _mm256_xor_si256(old, v[a]);
            v[d] = if V & V_SHIFT16 != 0 && SR == 12 {
                _mm256_or_si256(_mm256_srli_epi32::<16>(t), _mm256_slli_epi32::<16>(t))
            } else {
                _mm256_shuffle_epi8(t, rotate(k))
            };
            if V & V_SPILL != 0 && d == 15 {
                std::ptr::write_volatile(spill, v[d]);
            }
        };
        let step3 = |v: &mut [__m256i; 16], k: usize| {
            let [_, _, c, d] = g[k];
            v[c] = _mm256_add_epi32(v[c], v[d]);
        };
        let step4 = |v: &mut [__m256i; 16], k: usize| {
            let [_, b, c, _] = g[k];
            let t = _mm256_xor_si256(v[b], v[c]);
            v[b] = _mm256_or_si256(_mm256_srli_epi32::<SR>(t), _mm256_slli_epi32::<SL>(t));
        };
        if V & V_SEQ != 0 {
            for k in 0..4 {
                step1(v, k);
                step2(v, k);
                step3(v, k);
                step4(v, k);
            }
        } else if V & V_PAIRS != 0 {
            for p in 0..2 {
                for k in 2 * p..2 * p + 2 {
                    step1(v, k);
                }
                for k in 2 * p..2 * p + 2 {
                    step2(v, k);
                }
                for k in 2 * p..2 * p + 2 {
                    step3(v, k);
                }
                for k in 2 * p..2 * p + 2 {
                    step4(v, k);
                }
            }
        } else {
            for k in 0..4 {
                step1(v, k);
            }
            for k in 0..4 {
                step2(v, k);
            }
            for k in 0..4 {
                step3(v, k);
            }
            for k in 0..4 {
                step4(v, k);
            }
        }
    }
}

#[allow(unsafe_code)]
/// The AVX2 form for a CPU without AVX-512: eight leaves in the eight
/// lanes, as the shared body, arranged for sixteen ymm registers.
///
/// What differs from [`absorb_body`]: the message is transposed ONCE per
/// group into a private aligned scratch ([`Scratch`]) and every round reads
/// its words from there as memory operands, so the sixteen message vectors
/// never compete with the sixteen working vectors for registers; the four
/// `g`s of a column or diagonal step run side by side ([`half4`]); and
/// each `a += m + b` adds the message first. The chaining values are
/// gathered word-major once per call and written back once, at the end.
///
/// SAFETY (for callers): AVX2 must be present; `groups` whole groups.
#[target_feature(enable = "avx2")]
unsafe fn absorb_avx2_bulk(halves: &mut [[[u32; 8]; LANES]; 2], groups: &[u8], counter: u64) {
    // SAFETY: the body's precondition is this function's.
    unsafe { bulk_body::<0>(halves, groups, counter) }
}

#[allow(unsafe_code)]
/// MEASURING: the bulk kernel in arrangement `V`.
///
/// SAFETY (for callers): AVX2 must be present; `groups` whole groups.
#[cfg(test)]
#[target_feature(enable = "avx2")]
pub(crate) unsafe fn absorb_avx2_bulk_v<const V: u32>(
    halves: &mut [[[u32; 8]; LANES]; 2],
    groups: &[u8],
    counter: u64,
) {
    // SAFETY: the body's precondition is this function's.
    unsafe { bulk_body::<V>(halves, groups, counter) }
}

#[allow(unsafe_code)]
/// The bulk kernel's body; see [`absorb_avx2_bulk`].
#[inline(always)]
unsafe fn bulk_body<const V: u32>(
    halves: &mut [[[u32; 8]; LANES]; 2],
    groups: &[u8],
    counter: u64,
) {
    // SAFETY: AVX2 by the caller's target feature. `halves` is 64
    // words, read and written as eight rows of eight at `states + 32 * l`;
    // every group load is inside one whole group, which `as_chunks` yields
    // only whole; every scratch access is inside `scratch`, whose
    // alignment is 32 by its type.
    unsafe {
        let states = halves.as_mut_ptr().cast::<u8>();
        let mut scratch = Scratch {
            m: [_mm256_setzero_si256(); 16],
            tables: [
                [[_mm256_loadu_si256(ROR16.as_ptr().cast::<__m256i>()); 4]; 2],
                [[_mm256_loadu_si256(ROR8.as_ptr().cast::<__m256i>()); 4]; 2],
            ],
            h: gather(states, 32),
            spill: _mm256_setzero_si256(),
        };
        let mut counter = counter;
        let (whole, _) = groups.as_chunks::<GROUP>();
        for group in whole {
            counter += BLOCK as u64;
            let low = gather(group.as_ptr(), BLOCK);
            let high = gather(group.as_ptr().add(32), BLOCK);
            for i in 0..8 {
                _mm256_store_si256(&raw mut scratch.m[i], low[i]);
                _mm256_store_si256(&raw mut scratch.m[i + 8], high[i]);
            }
            // Read back from memory, not forwarded from the transpose's
            // registers: what the rounds read is the scratch, and the
            // compiler is free to keep or reload it as registers allow.
            let at: *mut Scratch = std::hint::black_box(&raw mut scratch);
            let mut v: [__m256i; 16] = std::array::from_fn(|i| {
                if i < 8 {
                    _mm256_load_si256(&raw const (*at).h[i])
                } else {
                    _mm256_set1_epi32(IV[i - 8] as i32)
                }
            });
            v[12] = _mm256_xor_si256(v[12], _mm256_set1_epi32(counter as i32));
            v[13] = _mm256_xor_si256(v[13], _mm256_set1_epi32((counter >> 32) as i32));
            if V & V_SPILL != 0 {
                std::ptr::write_volatile(&raw mut (*at).spill, v[15]);
            }
            macro_rules! round {
                ($r:expr) => {{
                    const S: [usize; 16] = SIGMA[$r];
                    let at: *mut Scratch = if V & V_BARRIER != 0 {
                        std::hint::black_box(at)
                    } else {
                        at
                    };
                    half4::<V, 12, 20>(&mut v, COLUMNS, at, [S[0], S[2], S[4], S[6]], 0, 0);
                    half4::<V, 7, 25>(&mut v, COLUMNS, at, [S[1], S[3], S[5], S[7]], 1, 0);
                    half4::<V, 12, 20>(&mut v, DIAGONALS, at, [S[8], S[10], S[12], S[14]], 0, 1);
                    half4::<V, 7, 25>(&mut v, DIAGONALS, at, [S[9], S[11], S[13], S[15]], 1, 1);
                }};
            }
            round!(0);
            round!(1);
            round!(2);
            round!(3);
            round!(4);
            round!(5);
            round!(6);
            round!(7);
            round!(8);
            round!(9);
            if V & V_SPILL != 0 {
                v[15] = std::ptr::read_volatile(&raw const (*at).spill);
            }
            for i in 0..8 {
                let h = _mm256_load_si256(&raw const (*at).h[i]);
                let folded = _mm256_xor_si256(h, _mm256_xor_si256(v[i], v[i + 8]));
                _mm256_store_si256(&raw mut (*at).h[i], folded);
            }
        }
        let rows = transpose(scratch.h);
        for (l, row) in rows.iter().enumerate() {
            _mm256_storeu_si256(states.add(32 * l).cast::<__m256i>(), *row);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{compress, initial, BLOCK, GROUP, LANES};
    use super::*;

    /// The scalar form of exactly what the kernel does: leaf `l` takes
    /// block `l` of every group, at the running counter, no flags.
    fn scalar(halves: &mut [[[u32; 8]; LANES]; 2], groups: &[u8], counter: u64) {
        let mut counter = counter;
        for group in groups.as_chunks::<GROUP>().0 {
            counter += BLOCK as u64;
            for leaf in 0..8 {
                let block: &[u8; BLOCK] = group[leaf * BLOCK..(leaf + 1) * BLOCK]
                    .try_into()
                    .expect("one block");
                compress(
                    &mut halves[leaf / LANES][leaf % LANES],
                    block,
                    counter,
                    false,
                    false,
                );
            }
        }
    }

    fn forms() -> Vec<Form> {
        let mut forms = Vec::new();
        if avx2_supported() {
            forms.push(Form::Avx2);
            forms.push(Form::Avx2Bulk);
        }
        if avx512_supported() {
            forms.push(Form::Avx512);
        }
        if forms.is_empty() {
            eprintln!("no AVX2 on this CPU: the lane kernels were not run");
        }
        forms
    }

    #[test]
    fn every_form_matches_the_scalar_compression() {
        let mut rng = rarkit_testdata::Seeded::new(0x0123_4567_89AB_CDEF);
        let mut data = vec![0u8; 64 * GROUP];
        for byte in data.iter_mut() {
            *byte = rng.next_u64() as u8;
        }
        for form in forms() {
            for trial in 0..40 {
                let groups = (trial % 9) + 1;
                let counter = if trial % 3 == 0 {
                    0
                } else {
                    (rng.next_u64() >> 20) & !(BLOCK as u64 - 1)
                };
                let start = ((rng.next_u64() as usize) % 8) * GROUP;
                let input = &data[start..start + groups * GROUP];
                let mut want: [[[u32; 8]; LANES]; 2] = std::array::from_fn(|half| {
                    std::array::from_fn(|lane| {
                        let mut h = initial((half * LANES + lane) as u64, 0);
                        for word in h.iter_mut() {
                            *word ^= rng.next_u64() as u32;
                        }
                        h
                    })
                });
                let mut got = want;
                scalar(&mut want, input, counter);
                absorb(form, &mut got, input, counter);
                assert_eq!(got, want, "{form:?} groups {groups} counter {counter}");
            }
        }
    }

    #[test]
    fn a_form_is_a_stream_across_any_group_split() {
        let mut rng = rarkit_testdata::Seeded::new(0x5F69_CA1F_018D_9BFF);
        let mut data = vec![0u8; 40 * GROUP];
        for byte in data.iter_mut() {
            *byte = rng.next_u64() as u8;
        }
        for form in forms() {
            let fresh: [[[u32; 8]; LANES]; 2] = std::array::from_fn(|half| {
                std::array::from_fn(|lane| initial((half * LANES + lane) as u64, 0))
            });
            let mut whole = fresh;
            absorb(form, &mut whole, &data, 0);
            for cut in [1usize, 7, 20, 39] {
                let mut split = fresh;
                absorb(form, &mut split, &data[..cut * GROUP], 0);
                absorb(form, &mut split, &data[cut * GROUP..], (cut * BLOCK) as u64);
                assert_eq!(split, whole, "{form:?} cut {cut}");
            }
        }
    }

    /// Eight leaves at random chaining values, as the differential starts.
    fn random_halves(rng: &mut rarkit_testdata::Seeded) -> [[[u32; 8]; LANES]; 2] {
        std::array::from_fn(|half| {
            std::array::from_fn(|lane| {
                let mut h = initial((half * LANES + lane) as u64, 0);
                for word in h.iter_mut() {
                    *word ^= rng.next_u64() as u32;
                }
                h
            })
        })
    }

    /// The edges of the bulk kernel's loop: 0, 1, 2, 7 and many groups;
    /// the input at every offset 0 to 31 from a 32-byte line; counters at
    /// zero, just under the high word's first carry, and as near
    /// `u64::MAX` as the groups allow without wrapping.
    #[test]
    fn every_form_matches_the_scalar_compression_at_the_edges() {
        let mut rng = rarkit_testdata::Seeded::new(0x2B5F_77A0_C3D1_9E04);
        const MANY: usize = 41;
        let mut data = vec![0u8; MANY * GROUP + 64];
        for byte in data.iter_mut() {
            *byte = rng.next_u64() as u8;
        }
        // The buffer's own alignment is the allocator's; count the offset
        // from the first 32-byte line inside it.
        let line = data.as_ptr().align_offset(32);
        for form in forms() {
            for groups in [0usize, 1, 2, 7, MANY] {
                let span = (groups * GROUP) as u64 / 8;
                let counters = [
                    0,
                    (1u64 << 32) - 2 * BLOCK as u64,
                    (u64::MAX - span) & !(BLOCK as u64 - 1),
                ];
                for offset in 0..32 {
                    for counter in counters {
                        let at = line + offset;
                        let input = &data[at..at + groups * GROUP];
                        let mut want = random_halves(&mut rng);
                        let mut got = want;
                        scalar(&mut want, input, counter);
                        absorb(form, &mut got, input, counter);
                        assert_eq!(
                            got, want,
                            "{form:?} groups {groups} offset {offset} counter {counter:#x}"
                        );
                    }
                }
            }
        }
    }

    /// The last group ends on the last readable byte before a page the
    /// process may not touch: a kernel that read one byte past its groups
    /// would fault here.
    #[cfg(unix)]
    #[test]
    #[allow(unsafe_code)]
    fn no_form_reads_past_the_last_group() {
        // SAFETY: `sysconf` reads a constant.
        let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).expect("a size");
        let pages = (8 * GROUP + 32).div_ceil(page) + 1;
        // SAFETY: an anonymous private mapping of `pages` pages, checked
        // below; nothing else refers to it.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                pages * page,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(base, libc::MAP_FAILED);
        let guard = base.cast::<u8>().wrapping_add((pages - 1) * page);
        // SAFETY: the last page of the mapping just made.
        assert_eq!(
            unsafe { libc::mprotect(guard.cast(), page, libc::PROT_NONE) },
            0
        );
        let readable = (pages - 1) * page;
        // SAFETY: the first `readable` bytes of the mapping are readable
        // and writable, and nothing else aliases them while this slice
        // lives.
        let bytes = unsafe { std::slice::from_raw_parts_mut(base.cast::<u8>(), readable) };
        let mut rng = rarkit_testdata::Seeded::new(0x7A11_0F2D_5C3E_8B91);
        for byte in bytes.iter_mut() {
            *byte = rng.next_u64() as u8;
        }
        for form in forms() {
            for groups in [1usize, 2, 7, 8] {
                for offset in [0usize, 1, 31] {
                    // The input ends `offset` bytes short of the guard, so
                    // offset 0 is the case that faults on any overread.
                    let end = readable - offset;
                    let input = &bytes[end - groups * GROUP..end];
                    let mut want = random_halves(&mut rng);
                    let mut got = want;
                    scalar(&mut want, input, 0);
                    absorb(form, &mut got, input, 0);
                    assert_eq!(got, want, "{form:?} groups {groups} offset {offset}");
                }
            }
        }
        // SAFETY: the mapping made above, no slice of it alive past here.
        assert_eq!(unsafe { libc::munmap(base, pages * page) }, 0);
    }

    /// A whole BLAKE2sp through package L's leaves with `form` as the
    /// kernel, from the start of a stream.
    fn hash_with(form: Option<Form>, data: &[u8]) -> [u8; 32] {
        let mut leaves = super::super::Leaves::new();
        let tail = data.len().div_ceil(GROUP).saturating_sub(2) * GROUP;
        match form {
            Some(form) => absorb(form, &mut leaves.halves, &data[..tail], 0),
            None => super::super::absorb_both(&mut leaves.halves, &data[..tail], 0),
        }
        leaves.counter = (tail / GROUP * BLOCK) as u64;
        leaves.finish(&data[tail..])
    }

    /// Every form's whole hash is the control crate's, at the lengths
    /// around the withheld groups.
    #[test]
    fn every_form_hashes_as_the_control_crate() {
        let mut rng = rarkit_testdata::Seeded::new(0x0DD5_3A6C_91E2_4F70);
        let mut data = vec![0u8; 9 * GROUP + 3];
        for byte in data.iter_mut() {
            *byte = rng.next_u64() as u8;
        }
        for form in forms() {
            for len in [
                0usize,
                1,
                511,
                512,
                513,
                1024,
                1536,
                1537,
                4096,
                9 * GROUP + 3,
            ] {
                let want = blake2s_simd::blake2sp::blake2sp(&data[..len]);
                assert_eq!(
                    hash_with(Some(form), &data[..len])[..],
                    want.as_bytes()[..],
                    "{form:?} length {len}"
                );
            }
        }
    }

    /// MEASURING ONLY, run by hand with `--ignored --nocapture` on the box
    /// being counted: nanoseconds a byte of each form against the control
    /// crate, for 4 MiB feeds into one stream and for whole hashes of
    /// small lengths. Interleaved arms, the least of seven trials.
    #[cfg(feature = "x86-wide-knob")]
    #[test]
    #[ignore]
    fn time_the_forms() {
        use std::time::Instant;
        let mut rng = rarkit_testdata::Seeded::new(0x51DE_BA5E_0000_0001);
        let feed = 4usize << 20;
        let mut data = vec![0u8; feed];
        for byte in data.iter_mut() {
            *byte = rng.next_u64() as u8;
        }
        let mut arms: Vec<(String, Option<Form>)> = vec![("crate".into(), None)];
        for form in forms() {
            arms.push((format!("{form:?}"), Some(form)));
        }
        let only = std::env::var("RARKIT_TIME_FEEDS_ONLY").is_ok();
        let reps = 24;
        let mut best = vec![f64::MAX; arms.len()];
        for _ in 0..7 {
            for (i, (_, form)) in arms.iter().enumerate() {
                let start = Instant::now();
                match form {
                    None => {
                        let mut state = blake2s_simd::blake2sp::State::new();
                        for _ in 0..reps {
                            state.update(&data);
                        }
                        std::hint::black_box(state.finalize());
                    }
                    Some(form) => {
                        let mut halves = super::super::Leaves::new().halves;
                        for rep in 0..reps {
                            absorb(*form, &mut halves, &data, (rep * feed / 8) as u64);
                        }
                        std::hint::black_box(halves);
                    }
                }
                let ns = start.elapsed().as_nanos() as f64 / (reps * feed) as f64;
                best[i] = best[i].min(ns);
            }
        }
        for ((name, _), ns) in arms.iter().zip(&best) {
            println!(
                "feed4MiB {name:>9} {ns:.4} ns/B  {:.3}x crate",
                ns / best[0]
            );
        }
        if avx2_supported() {
            time_the_variants(&data, best[0]);
        }
        if only {
            return;
        }
        for len in [
            1024usize,
            4096,
            16384,
            32768,
            65536,
            131072,
            262144,
            1 << 20,
        ] {
            let count = (64 << 20) / len;
            let mut best = vec![f64::MAX; arms.len()];
            for _ in 0..7 {
                for (i, (_, form)) in arms.iter().enumerate() {
                    let start = Instant::now();
                    for k in 0..count {
                        let at = (k * 4096) % (feed - len);
                        let bytes = std::hint::black_box(&data[at..at + len]);
                        match form {
                            None => {
                                std::hint::black_box(blake2s_simd::blake2sp::blake2sp(bytes));
                            }
                            Some(_) => {
                                std::hint::black_box(hash_with(*form, bytes));
                            }
                        }
                    }
                    let ns = start.elapsed().as_nanos() as f64 / (count * len) as f64;
                    best[i] = best[i].min(ns);
                }
            }
            for ((name, _), ns) in arms.iter().zip(&best) {
                println!(
                    "hash{len:>7} {name:>9} {ns:.4} ns/B  {:.3}x crate",
                    ns / best[0]
                );
            }
        }
    }

    /// MEASURING ONLY: every arrangement of the bulk kernel on 4 MiB
    /// feeds, against `crate_ns`, each checked against the scalar first.
    #[cfg(feature = "x86-wide-knob")]
    #[allow(unsafe_code)]
    fn time_the_variants(data: &[u8], crate_ns: f64) {
        use std::time::Instant;
        type Kernel = unsafe fn(&mut [[[u32; 8]; LANES]; 2], &[u8], u64);
        let arms: [(u32, Kernel); 8] = [
            (0, absorb_avx2_bulk_v::<0>),
            (1, absorb_avx2_bulk_v::<1>),
            (2, absorb_avx2_bulk_v::<2>),
            (4, absorb_avx2_bulk_v::<4>),
            (8, absorb_avx2_bulk_v::<8>),
            (16, absorb_avx2_bulk_v::<16>),
            (24, absorb_avx2_bulk_v::<24>),
            (17, absorb_avx2_bulk_v::<17>),
        ];
        let mut rng = rarkit_testdata::Seeded::new(0xFEED);
        let start = random_halves(&mut rng);
        let mut want = start;
        scalar(&mut want, &data[..9 * GROUP], 1 << 20);
        for (bits, kernel) in arms {
            let mut got = start;
            // SAFETY: the caller checked AVX2; whole groups.
            unsafe { kernel(&mut got, &data[..9 * GROUP], 1 << 20) };
            assert_eq!(got, want, "variant {bits}");
        }
        let reps = 24;
        let mut best = [f64::MAX; 8];
        for _ in 0..7 {
            for (i, (_, kernel)) in arms.iter().enumerate() {
                let mut halves = super::super::Leaves::new().halves;
                let start = Instant::now();
                for rep in 0..reps {
                    // SAFETY: as above.
                    unsafe { kernel(&mut halves, data, (rep * data.len() / 8) as u64) };
                }
                std::hint::black_box(halves);
                let ns = start.elapsed().as_nanos() as f64 / (reps * data.len()) as f64;
                best[i] = best[i].min(ns);
            }
        }
        for ((bits, _), ns) in arms.iter().zip(&best) {
            println!(
                "feed4MiB  variant{bits:>2} {ns:.4} ns/B  {:.3}x crate",
                ns / crate_ns
            );
        }
    }
}
