//! Test support for spec F 3.2.6.4 V9: a RAR 5 archive of three stored
//! members, `a.txt`, `b.txt` and `c.txt`, the first carrying a version
//! record (extra record type 4) whose number vint is given BYTE FOR BYTE,
//! so a test can state any value in any length, ten bytes, eleven,
//! sixty-four, whatever the crate's own vint reader would refuse.
//!
//! The arms copy the probe the specification names
//! (`vectors-F/version-number-range/`, its table): three stored members,
//! the first with a version record. Nothing here is a writer; the block
//! shapes are spec F 3.2's, and each arm was handed to reference unrar
//! 7.23 when the tests were written (1 Dec 2026), which read every one as
//! the table says.
#![allow(dead_code)]

/// The members and their contents, in archive order.
pub const MEMBERS: [(&str, &[u8]); 3] = [
    ("a.txt", b"alpha\n"),
    ("b.txt", b"bravo\n"),
    ("c.txt", b"charlie\n"),
];

/// `value` as a RAR 5 vint written in exactly `len` bytes: the groups the
/// value needs, then groups of zero bits, every byte but the last with its
/// top bit set. Panics if `len` is too short for the value.
pub fn vint_in(value: u128, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut rest = value;
    for i in 0..len {
        let group = (rest & 0x7f) as u8;
        rest >>= 7;
        out.push(if i + 1 < len { group | 0x80 } else { group });
    }
    assert_eq!(rest, 0, "{value} does not fit {len} vint bytes");
    out
}

/// `value` as its shortest vint.
pub fn vint(value: u128) -> Vec<u8> {
    let bits = 128 - value.leading_zeros() as usize;
    vint_in(value, bits.div_ceil(7).max(1))
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

/// `body` (from the block's type field on) behind its size and CRC-32.
fn block(body: &[u8]) -> Vec<u8> {
    let mut sized = vint(body.len() as u128);
    sized.extend_from_slice(body);
    let mut out = crc32(&sized).to_le_bytes().to_vec();
    out.extend_from_slice(&sized);
    out
}

/// A stored file header for `name` holding `data`, with `extra` as its
/// extra area (none when empty).
fn file_header(name: &str, data: &[u8], extra: &[u8]) -> Vec<u8> {
    let mut body = vint(2); // type: file header
    let flags = if extra.is_empty() { 0x02 } else { 0x03 };
    body.extend(vint(flags));
    if !extra.is_empty() {
        body.extend(vint(extra.len() as u128));
    }
    body.extend(vint(data.len() as u128)); // data size
    body.extend(vint(0x04)); // file flags: a data CRC-32 follows
    body.extend(vint(data.len() as u128)); // unpacked size
    body.extend(vint(0x20)); // attributes: archive
    body.extend_from_slice(&crc32(data).to_le_bytes());
    body.extend(vint(0)); // compression: version 0, stored
    body.extend(vint(0)); // host: Windows
    body.extend(vint(name.len() as u128));
    body.extend_from_slice(name.as_bytes());
    body.extend_from_slice(extra);
    block(&body)
}

/// The three members, the first with a version record whose flags are 0
/// and whose number is `number`, as given; `None` puts no record there.
pub fn archive(number: Option<&[u8]>) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    // Main header: type 1, no header flags, no archive flags.
    out.extend(block(&[1, 0, 0]));
    for (index, (name, data)) in MEMBERS.iter().enumerate() {
        let mut extra = Vec::new();
        if let (0, Some(number)) = (index, number) {
            let mut record = vint(4); // type: version
            record.push(0); // flags
            record.extend_from_slice(number);
            extra = vint(record.len() as u128);
            extra.extend(record);
        }
        out.extend(file_header(name, data, &extra));
        out.extend_from_slice(data);
    }
    // End of archive: type 5, no header flags, no end flags.
    out.extend(block(&[5, 0, 0]));
    out
}

/// One arm of the table: its label, the number's vint bytes, and the
/// version the reference reads from it (`None`: a CURRENT file).
pub struct Arm {
    pub label: &'static str,
    pub number: Vec<u8>,
    pub version: Option<u32>,
    /// What reference unrar 7.23 for macOS arm64 read on 1 Dec 2026 where
    /// it differs from `version`: only a number written in EXACTLY eleven
    /// bytes, which the reference reads as version 0 and V9's rule takes
    /// by its low 32 bits (see the note on [`arms`]).
    pub reference: Option<Option<u32>>,
}

/// Every row of spec F 3.2.6.4 V9's table, in its order, then the arms
/// that pin the boundary of its vint length.
///
/// THE ONE DIFFERENCE FROM THE REFERENCE, measured 1 Dec 2026 against
/// unrar 7.23 for macOS arm64: the reference takes the low 32 bits of a
/// vint of up to TEN bytes and reads one of eleven bytes or more as
/// version 0 (`5` and `2^64 + 3` each written in eleven bytes are listed
/// as plain `a.txt`; `2^64 + 3` in its shortest form, ten bytes, is
/// `a.txt;3`). V9's rule, which rarkit follows, takes eleven bytes too,
/// and its table labels `2^64 + 3` an "11 byte vint" although its
/// shortest form is ten. Here the table's `2^64` and `2^64 + 3` rows are
/// written in eleven bytes as labelled, and a ten byte `2^64 + 3` and an
/// eleven byte `5` are added. Open in spec F: the probe's byte counts,
/// and whether the rule's "eleven" is the reference's ten.
pub fn arms() -> Vec<Arm> {
    let p = |n: u32| 1u128 << n;
    let short = |label, value: u128, version| Arm {
        label,
        number: vint(value),
        version,
        reference: None,
    };
    let long = |label, value: u128, len, version| Arm {
        label,
        number: vint_in(value, len),
        version,
        reference: None,
    };
    let eleven = |label, value: u128, version| Arm {
        label,
        number: vint_in(value, 11),
        version,
        reference: Some(None),
    };
    vec![
        short("1", 1, Some(1)),
        short("2^31", p(31), Some(1 << 31)),
        short("2^32-2", p(32) - 2, Some(u32::MAX - 1)),
        short("2^32-1", p(32) - 1, Some(u32::MAX)),
        short("2^32", p(32), None),
        short("2^40", p(40), None),
        short("2^63", p(63), None),
        short("2^64-1", p(64) - 1, Some(u32::MAX)),
        long("1-in-10-bytes", 1, 10, Some(1)),
        long("2^64 (11 byte vint)", p(64), 11, None),
        short("2^32+5", p(32) + 5, Some(5)),
        short("2^40+7", p(40) + 7, Some(7)),
        eleven("2^64+3 (11 byte vint)", p(64) + 3, Some(3)),
        long("1-in-12-bytes", 1, 12, None),
        long("5-in-12-bytes", 5, 12, None),
        long("2^32-1-in-12-bytes", p(32) - 1, 12, None),
        short("2^77+9 (12 byte vint)", p(77) + 9, None),
        long("1-in-16-bytes", 1, 16, None),
        short("2^105+3 (16 byte vint)", p(105) + 3, None),
        short("2^105 (16 byte vint)", p(105), None),
        long("1-in-20-bytes", 1, 20, None),
        long("1-in-64-bytes", 1, 64, None),
        // The boundary: ten bytes taken by both, eleven by the rule only.
        long("2^64+3 in 10 bytes", p(64) + 3, 10, Some(3)),
        long("5-in-10-bytes", 5, 10, Some(5)),
        eleven("5-in-11-bytes", 5, Some(5)),
    ]
}
