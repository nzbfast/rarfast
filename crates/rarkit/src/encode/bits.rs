//! The bit output both encoders write through.
//!
//! RAR lays its bit fields down most significant bit first, out of bytes
//! taken in order, so this is the mirror of the decoder's reader. The
//! writer keeps a 64 bit accumulator and flushes whole bytes, which keeps
//! per field work off the token path.

/// A most significant bit first writer over a growable byte buffer.
#[derive(Default)]
pub(crate) struct BitWriter {
    bytes: Vec<u8>,
    /// The bits not yet flushed, left aligned in the high bits.
    acc: u64,
    /// How many bits of `acc` are valid: under 32 between calls.
    have: u32,
}

impl BitWriter {
    /// An empty writer.
    pub(crate) fn new() -> BitWriter {
        BitWriter::default()
    }

    /// Start again, keeping the buffer so no block allocates.
    pub(crate) fn clear(&mut self) {
        self.bytes.clear();
        self.acc = 0;
        self.have = 0;
    }

    /// Write the low `count` bits of `value`, most significant first.
    #[inline]
    pub(crate) fn push(&mut self, value: u32, count: u8) {
        debug_assert!(count <= 32);
        debug_assert!(count == 32 || value < (1u32 << count) || count == 0);
        if count == 0 {
            return;
        }
        // Fewer than 32 bits are ever held between calls, so a field of up
        // to 32 fits the accumulator; whole 32 bit words go out at once,
        // which is one store for several fields where a byte at a time was
        // one store and one capacity check per byte.
        self.acc |= u64::from(value) << (64 - self.have - u32::from(count));
        self.have += u32::from(count);
        if self.have >= 32 {
            self.bytes
                .extend_from_slice(&((self.acc >> 32) as u32).to_be_bytes());
            self.acc <<= 32;
            self.have -= 32;
        }
    }

    /// Pad with zero bits up to the next byte boundary, which is where a
    /// RAR 2.9 block header begins.
    #[inline]
    pub(crate) fn align(&mut self) {
        if !self.have.is_multiple_of(8) {
            self.push(0, (8 - self.have % 8) as u8);
        }
    }

    /// Write a canonical code.
    #[inline]
    pub(crate) fn push_code(&mut self, code: Code) {
        self.push(code.bits, code.len);
    }

    /// The writer for the length of one loop, its accumulator held by
    /// value: [`Held::push_u56`] writes with the accumulator, its bit
    /// count and the output's next byte in registers, where a loop that
    /// pushes through `&mut BitWriter` loads and stores them around every
    /// field. It holds up to 63 bits and stores a whole 64 bit word when
    /// they run over, straight into the buffer's spare capacity, so no
    /// byte is zeroed first and no field checks the buffer's length. The
    /// bits go back to the writer when the [`Held`] is dropped. The same
    /// bits in the same order.
    #[inline]
    pub(crate) fn hold(&mut self) -> Held<'_> {
        let (ptr, end) = self.spare();
        Held {
            acc: self.acc,
            have: self.have,
            ptr,
            end,
            writer: self,
        }
    }

    /// The writer for the length of one loop, as [`BitWriter::hold`] is,
    /// with NO branch on how many bits are held. [`Held`] stores a word
    /// when its accumulator runs over, which in a token loop turns on the
    /// widths of the codes just written; where nearly every token is a
    /// literal of a few bits that is a guess the processor gets wrong
    /// every few tokens. This one stores the accumulator's eight bytes at
    /// the output's end after every field and moves the end past the
    /// whole bytes among them: more work a field, and steadier. Timed on
    /// the fast level 1 (one 4 GiB member, one thread, aarch64): 1.9
    /// percent faster than [`Held`]; counted at levels 2 and 3, where
    /// matches carry the bits, about 3 percent slower, so those keep
    /// [`Held`]. The same bits in the same order either way; the writer
    /// has its bytes, and under eight bits waiting, when the [`Steady`]
    /// is dropped.
    #[inline]
    pub(crate) fn steady(&mut self) -> Steady<'_> {
        // Under eight bits held from here on, so a field of up to 56
        // fits beside them.
        while self.have >= 8 {
            self.bytes.push((self.acc >> 56) as u8);
            self.acc <<= 8;
            self.have -= 8;
        }
        let (ptr, end) = self.spare();
        Steady {
            acc: self.acc,
            have: self.have,
            ptr,
            end,
            writer: self,
        }
    }

    /// The buffer's next byte and the last place a word may be stored,
    /// with room for at least one word: the cursor a held writer stores
    /// through. Every byte from the buffer's length up to the cursor is
    /// written before the length is moved over it ([`BitWriter::settle`]).
    #[inline]
    #[allow(unsafe_code)]
    fn spare(&mut self) -> (*mut u8, *mut u8) {
        if self.bytes.capacity() - self.bytes.len() < WORD {
            self.bytes.reserve(HELD_ROOM);
        }
        let len = self.bytes.len();
        let cap = self.bytes.capacity();
        debug_assert!(cap - len >= WORD);
        // `as_mut_ptr` makes no reference to the buffer, so the cursor
        // stays valid until the buffer is touched again, which only
        // `settle` and `regrow` do, through the held writer that owns
        // the borrow.
        let base = self.bytes.as_mut_ptr();
        // SAFETY: `len + WORD <= cap`, just made so, so both offsets lie
        // inside the one allocation `base` points into.
        unsafe { (base.add(len), base.add(cap - WORD)) }
    }

    /// Move the buffer's length up to a held writer's cursor.
    ///
    /// # Safety
    ///
    /// `ptr` came from [`BitWriter::spare`] (or a later `regrow`) on this
    /// buffer, untouched since but through that writer, and was moved
    /// only past bytes the writer stored: every byte under it is written.
    #[inline]
    #[allow(unsafe_code)]
    unsafe fn settle(&mut self, ptr: *mut u8) {
        // SAFETY: by the contract, `ptr` lies in the buffer's allocation
        // at or past its length (a cursor only moves forward from
        // `base + len`) and at most at its capacity (a word is stored
        // only at or under `cap - WORD`).
        unsafe {
            let len = ptr.cast_const().offset_from_unsigned(self.bytes.as_ptr());
            debug_assert!(len >= self.bytes.len() && len <= self.bytes.capacity());
            // SAFETY: every byte under `ptr` is written (the contract).
            self.bytes.set_len(len);
        }
    }

    /// A held writer's buffer is full: keep what it wrote and give it
    /// room for [`HELD_ROOM`] bytes more.
    ///
    /// # Safety
    ///
    /// As [`BitWriter::settle`].
    #[cold]
    #[inline(never)]
    #[allow(unsafe_code)]
    unsafe fn regrow(&mut self, ptr: *mut u8) -> (*mut u8, *mut u8) {
        // SAFETY: the contract is `settle`'s.
        unsafe { self.settle(ptr) };
        self.bytes.reserve(HELD_ROOM);
        self.spare()
    }

    /// Pad the last byte with zero bits and return the bytes, with the
    /// number of valid bits in the last one.
    pub(crate) fn finish(&mut self) -> (&[u8], u8) {
        while self.have >= 8 {
            self.bytes.push((self.acc >> 56) as u8);
            self.acc <<= 8;
            self.have -= 8;
        }
        let valid = if self.have == 0 { 8 } else { self.have as u8 };
        if self.have > 0 {
            self.bytes.push((self.acc >> 56) as u8);
            self.acc = 0;
            self.have = 0;
        }
        (&self.bytes, valid)
    }
}

/// A [`BitWriter`] held for one loop: see [`BitWriter::hold`].
pub(crate) struct Held<'a> {
    writer: &'a mut BitWriter,
    /// The bits not yet stored, left aligned; the bits under them are 0.
    acc: u64,
    /// How many bits of `acc` are valid: under 64.
    have: u32,
    /// Where the next word goes, in the writer's buffer at or past its
    /// length: every byte between is written.
    ptr: *mut u8,
    /// The last place a word fits in the buffer's capacity.
    end: *mut u8,
}

/// The bytes a held writer stores at a time.
const WORD: usize = 8;

/// How far a held writer's buffer grows at a time, at the least.
const HELD_ROOM: usize = 16 << 10;

impl Held<'_> {
    /// Write the low `count` bits of `value`, most significant first:
    /// any field of up to 56 bits, so several codes and their extra bits
    /// go out as one.
    #[inline(always)]
    #[allow(unsafe_code)]
    pub(crate) fn push_u56(&mut self, value: u64, count: u8) {
        debug_assert!(count <= 56);
        debug_assert!(value >> count == 0);
        let total = self.have + u32::from(count);
        if total < 64 {
            // The shift is 1 to 63, or 64 when nothing is held and the
            // field is empty, where `value` is 0 and so is the result.
            self.acc |= value.wrapping_shl(64 - total);
            self.have = total;
        } else {
            // The accumulator fills: its 64 bits go out with the field's
            // top bits, and the field's low `rem` bits stay, left
            // aligned. Two shifts, as `rem` may be 0.
            let rem = total - 64;
            let full = self.acc | (value >> rem);
            if self.ptr > self.end {
                // SAFETY: `ptr` is this writer's cursor (`Held`'s fields).
                (self.ptr, self.end) = unsafe { self.writer.regrow(self.ptr) };
            }
            // SAFETY: `ptr <= end` and `end` is the last place a word
            // fits in the buffer's capacity (`BitWriter::spare`), so the
            // eight bytes are inside the allocation; they are written
            // here, so the cursor moves only past written bytes.
            unsafe {
                self.ptr
                    .cast::<[u8; WORD]>()
                    .write_unaligned(full.to_be_bytes());
                self.ptr = self.ptr.add(WORD);
            }
            self.acc = (value << 1) << (63 - rem);
            self.have = rem;
        }
    }
}

impl Drop for Held<'_> {
    #[inline]
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: `ptr` is this writer's cursor (`Held`'s fields).
        unsafe { self.writer.settle(self.ptr) };
        // The plain writer holds under 32 bits.
        if self.have >= 32 {
            self.writer
                .bytes
                .extend_from_slice(&((self.acc >> 32) as u32).to_be_bytes());
            self.acc <<= 32;
            self.have -= 32;
        }
        self.writer.acc = self.acc;
        self.writer.have = self.have;
    }
}

/// What a token loop writes through: [`Held`] or [`Steady`].
pub(crate) trait Push {
    /// [`Held::push_u56`].
    fn push_u56(&mut self, value: u64, count: u8);

    /// [`BitWriter::push`]: the token loops join their fields into
    /// [`Push::push_u56`], and the tests push through this.
    #[cfg(test)]
    #[inline(always)]
    fn push(&mut self, value: u32, count: u8) {
        debug_assert!(count <= 32);
        self.push_u56(u64::from(value), count);
    }

    /// [`BitWriter::push_code`].
    #[inline(always)]
    fn push_code(&mut self, code: Code) {
        self.push_u56(u64::from(code.bits), code.len);
    }
}

impl Push for Held<'_> {
    #[inline(always)]
    fn push_u56(&mut self, value: u64, count: u8) {
        Held::push_u56(self, value, count);
    }
}

/// A [`BitWriter`] held for one loop, storing whole bytes after every
/// field: see [`BitWriter::steady`].
pub(crate) struct Steady<'a> {
    writer: &'a mut BitWriter,
    /// The bits not yet passed, left aligned; the bits under them are 0.
    acc: u64,
    /// Under eight between pushes.
    have: u32,
    /// As [`Held`]'s.
    ptr: *mut u8,
    /// As [`Held`]'s.
    end: *mut u8,
}

impl Push for Steady<'_> {
    #[inline(always)]
    #[allow(unsafe_code)]
    fn push_u56(&mut self, value: u64, count: u8) {
        debug_assert!(count <= 56);
        debug_assert!(value >> count == 0);
        // Under eight bits are held, so the field fits: the shift is 1 to
        // 64, and 64 only for an empty field on none held, where `value`
        // is 0.
        let total = self.have + u32::from(count);
        self.acc |= value.wrapping_shl(64 - total);
        if self.ptr > self.end {
            // SAFETY: `ptr` is this writer's cursor (`Steady`'s fields).
            (self.ptr, self.end) = unsafe { self.writer.regrow(self.ptr) };
        }
        let whole = total / 8;
        // SAFETY: `ptr <= end`, so the word is inside the buffer's
        // capacity (`BitWriter::spare`); the cursor moves past the
        // `whole` bytes of it, at most seven, which are written here.
        unsafe {
            self.ptr
                .cast::<[u8; WORD]>()
                .write_unaligned(self.acc.to_be_bytes());
            self.ptr = self.ptr.add(whole as usize);
        }
        self.acc <<= 8 * whole;
        self.have = total - 8 * whole;
    }
}

impl Drop for Steady<'_> {
    #[inline]
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: `ptr` is this writer's cursor (`Steady`'s fields).
        unsafe { self.writer.settle(self.ptr) };
        self.writer.acc = self.acc;
        self.writer.have = self.have;
    }
}

/// One symbol's canonical code.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Code {
    /// The code itself, in the low `len` bits.
    pub(crate) bits: u32,
    /// Its width; zero means the symbol has no code.
    pub(crate) len: u8,
}

#[cfg(test)]
mod tests {
    use super::{BitWriter, Push};

    /// The plain writer's bytes for these fields, any field over 32 bits
    /// split in two.
    fn plain(lead: &[(u64, u8)], fields: &[(u64, u8)]) -> (Vec<u8>, u8) {
        let mut out = BitWriter::new();
        for &(value, count) in lead.iter().chain(fields) {
            if count > 32 {
                out.push((value >> 32) as u32, count - 32);
                out.push(value as u32, 32);
            } else {
                out.push(value as u32, count);
            }
        }
        let (bytes, bits) = out.finish();
        (bytes.to_vec(), bits)
    }

    /// The same fields with `lead` through the plain writer and `fields`
    /// through a held one, then the end.
    fn held(lead: &[(u64, u8)], fields: &[(u64, u8)], steady: bool) -> (Vec<u8>, u8) {
        let mut out = BitWriter::new();
        for &(value, count) in lead {
            out.push(value as u32, count);
        }
        if steady {
            let mut held = out.steady();
            for &(value, count) in fields {
                held.push_u56(value, count);
            }
        } else {
            let mut held = out.hold();
            for &(value, count) in fields {
                held.push_u56(value, count);
            }
        }
        let (bytes, bits) = out.finish();
        (bytes.to_vec(), bits)
    }

    /// A field of `count` bits, with its top and bottom bits set so a
    /// bit lost or shifted at either end shows.
    fn field(count: u8, salt: u64) -> (u64, u8) {
        if count == 0 {
            return (0, 0);
        }
        let mask = u64::MAX >> (64 - u32::from(count));
        let ends = (1u64 << (count - 1)) | 1;
        (
            (salt.wrapping_mul(0x9e37_79b9_7f4a_7c15) | ends) & mask,
            count,
        )
    }

    /// Fields that leave a held writer `fill` bits full: at most 56 a
    /// field.
    fn fill_to(fill: u32, salt: u64) -> Vec<(u64, u8)> {
        let mut fields = Vec::new();
        let mut left = fill;
        while left > 0 {
            let count = left.min(56) as u8;
            fields.push(field(count, salt ^ u64::from(left)));
            left -= u32::from(count);
        }
        fields
    }

    #[test]
    fn every_field_width_at_every_fill_writes_what_the_plain_writer_writes() {
        // A field of every width 0 to 56 pushed onto a held writer holding
        // every count of bits 0 to 63 (the steady one holds under eight,
        // but is pushed the same fields), then a field after it, so the
        // word that runs over and the bits left are both seen; taken with
        // 0 to 31 bits waiting in the plain writer.
        for steady in [false, true] {
            for lead_bits in [0u8, 1, 7, 8, 13, 31] {
                let lead = fill_to(u32::from(lead_bits), 3);
                for fill in 0..64u32 {
                    for count in 0..=56u8 {
                        let salt = u64::from(fill) << 8 | u64::from(count);
                        let mut fields = fill_to(fill, salt);
                        fields.push(field(count, !salt));
                        fields.push(field(11, salt + 1));
                        assert_eq!(
                            held(&lead, &fields, steady),
                            plain(&lead, &fields),
                            "steady {steady}, lead {lead_bits}, fill {fill}, count {count}"
                        );
                        // And handed back with the field's bits waiting.
                        fields.pop();
                        assert_eq!(
                            held(&lead, &fields, steady),
                            plain(&lead, &fields),
                            "steady {steady}, lead {lead_bits}, fill {fill}, count {count}, last"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_long_run_grows_the_buffer_and_goes_on_from_the_plain_writer() {
        // Enough fields to grow the buffer many times over, of widths a
        // token loop pushes most and of every width; held twice in a row
        // with plain fields between, as a block's tables then tokens.
        let mut source = rarkit_testdata::Seeded::new(0x7536_3477);
        let mut next = move || u64::from(source.next_u32()) << 32 | u64::from(source.next_u32());
        for round in 0..24 {
            let fields: Vec<(u64, u8)> = (0..20_000 + next() % 60_000)
                .map(|_| {
                    let count = match next() % 6 {
                        0 => (next() % 57) as u8,
                        1 => 0,
                        2 => 40 + (next() % 17) as u8,
                        _ => 1 + (next() % 15) as u8,
                    };
                    field(count, next())
                })
                .collect();
            let lead: Vec<(u64, u8)> = (0..(round % 9)).map(|k| ((k * 5 + 3) & 0x1f, 5)).collect();
            let cut = fields.len() / 2;
            let between = [(0x2au64, 6u8), (0x1, 1), (0xabc, 12)];
            let mut whole = fields[..cut].to_vec();
            whole.extend_from_slice(&between);
            whole.extend_from_slice(&fields[cut..]);
            let wanted = plain(&lead, &whole);
            for steady in [false, true] {
                let mut out = BitWriter::new();
                for &(value, count) in &lead {
                    out.push(value as u32, count);
                }
                for part in [&fields[..cut], &fields[cut..]] {
                    if steady {
                        let mut held = out.steady();
                        for &(value, count) in part {
                            held.push_u56(value, count);
                        }
                    } else {
                        let mut held = out.hold();
                        for &(value, count) in part {
                            held.push_u56(value, count);
                        }
                    }
                    if part.as_ptr() == fields.as_ptr() {
                        for &(value, count) in &between {
                            out.push(value as u32, count);
                        }
                    }
                }
                let (bytes, bits) = out.finish();
                assert_eq!(
                    (bytes.to_vec(), bits),
                    wanted,
                    "round {round}, steady {steady}"
                );
            }
        }
    }

    #[test]
    fn a_writer_held_and_cleared_starts_clean() {
        // A held writer handed back, the writer cleared and held again:
        // the buffer is reused and nothing of the first run shows.
        let mut out = BitWriter::new();
        {
            let mut held = out.hold();
            for k in 0..5000u64 {
                held.push_u56(k & 0x7f, 7);
            }
        }
        out.clear();
        {
            let mut held = out.steady();
            held.push_u56(0b101, 3);
        }
        assert_eq!(out.finish(), (&[0b1010_0000u8][..], 3));
    }
}
