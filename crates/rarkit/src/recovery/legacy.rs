//! The RAR 4 family's inline recovery records (spec L 3.7).
//!
//! Both kinds - the RAR 2.x protect header and the RAR 3.x `RR` subblock -
//! protect the archive bytes BEFORE their own header in 512-byte sectors,
//! with one 16-bit tag per sector and `r` parity sectors, parity sector `c`
//! being the XOR of every sector whose index is `c` modulo `r`. One damaged
//! sector per congruence class is recoverable, and a second one in the same
//! class is not.
//!
//! The final sector is PARTIAL, because it would run into the record's own
//! header, and it is covered like any other, zero-padded (spec L 3.7 and
//! 8.1). The genuine RAR 2.50 records show the tags and parity match only
//! when it is included, so this engine repairs it; its predecessor did not.

use std::io::Write;

use crate::checksum::{crc32, Crc32};
use crate::memory::MemoryPolicy;
use crate::recovery::io::{length, read_at_most, read_exact_at};
use crate::rev5::RepairReport;
use crate::source::RangeSource;
use crate::{Error, ErrorKind, RecoveryFailure, Resource, Result};

/// The format's sector.
pub(crate) const SECTOR: u64 = 512;
/// The RAR 2.x protect block's type byte.
const PROTECT_TYPE: u8 = 0x78;
/// Its header length, which the format fixes.
const PROTECT_HEADER: u64 = 26;
/// The eight bytes at offset 18 of a protect header.
const PROTECT_MARK: [u8; 8] = *b"Protect!";
/// The RAR 1.5 to 4.x file header's type.
const FILE_TYPE: u8 = 0x74;
/// The RAR 3.x subblock type.
const SUBBLOCK_TYPE: u8 = 0x7A;
/// The RAR 1.5 to 4.x signature.
const RAR4_SIGNATURE: [u8; 7] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00];
/// Flag bit that says a block header is followed by a data area whose
/// length is the four bytes at offset 7 (its low half, where a file or
/// subblock header also carries [`HIGH_SIZES`]).
const DATA_AREA_FOLLOWS: u16 = 0x8000;
/// Flag bit of a file or subblock header that says the high halves of its
/// two sizes follow the fixed fields (spec F 3.3.6).
const HIGH_SIZES: u16 = 0x0100;
/// The name of the subblock that is the recovery record.
const SUBBLOCK_NAME: [u8; 2] = *b"RR";
/// The eight bytes a RAR 3.x `RR` subblock carries after its name.
const SUBBLOCK_MARK: [u8; 8] = *b"Protect+";
/// What follows the name in an `RR` subblock's header: the mark, `r`,
/// `n` and four bytes that are zero (spec L 3.7).
const SUBBLOCK_FIELDS: u64 = 8 + 4 + 4 + 4;
/// The RAR 5 signature: a file that begins with it is a RAR 5 archive.
const RAR5_SIGNATURE: [u8; 8] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];
/// How far into a volume the RAR 4 signature is looked for.
const SIGNATURE_SCAN: u64 = 1 << 20;

/// One inline record of the RAR 4 family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LegacyRecord {
    /// The record's own header offset, which is where the protected bytes
    /// end.
    pub(crate) header_at: u64,
    /// The data area: the tags, then the parity sectors.
    pub(crate) data_at: u64,
    /// Protected sectors, the last one partial and zero-padded.
    pub(crate) sectors: u64,
    /// Parity sectors, which is also the number of congruence classes.
    /// For a RAR 3.x `RR` record this is the header's FIELD, taken as it
    /// is: it names a sector's class and the place of its parity sector,
    /// and sizes no memory and no loop (spec L 3.7).
    pub(crate) parity: u64,
    /// The data area's length as it lies in the file. A protect block's
    /// is `2n + 512r`; an `RR` record's is its header's data size, which
    /// may be longer (the rest is not read) or shorter (a parity sector
    /// held only in part still rebuilds what it covers).
    pub(crate) area: u64,
}

impl LegacyRecord {
    /// The data area a writer makes for these counts: `2n + 512r`.
    pub(crate) fn data_len(&self) -> u64 {
        (2 * self.sectors).saturating_add(SECTOR.saturating_mul(self.parity))
    }

    /// The protected bytes, which end at the header.
    fn protected(&self) -> u64 {
        self.header_at.min(self.sectors * SECTOR)
    }
}

/// The tag of one zero-padded sector: the low 16 bits of the bitwise NOT
/// of its CRC32 (spec L 3.7).
fn tag(sector: &[u8; SECTOR as usize]) -> u16 {
    !crc32(sector) as u16
}

/// Sector `index` of the protected prefix, zero-padded past its end.
fn read_sector(
    src: &dyn RangeSource,
    record: &LegacyRecord,
    index: u64,
) -> Result<[u8; SECTOR as usize]> {
    let mut sector = [0u8; SECTOR as usize];
    let start = index * SECTOR;
    let protected = record.protected();
    if start < protected {
        let want = (protected - start).min(SECTOR) as usize;
        read_exact_at(src, start, &mut sector[..want])?;
    }
    Ok(sector)
}

/// Find a RAR 2.x protect header or a RAR 3.x `RR` subblock in `src`
/// that is the named file's OWN.
///
/// Spec L 3.5.5 O2 holds here too: a record that is not the file's own is
/// never applied. A file that stores a RAR 4 family archive as a member
/// carries that archive's record as member bytes, whole and valid by
/// every test of 3.7, and it describes a file that begins further on.
/// Spec L 3.7 is silent on whose a record is; the rule here is rarkit's,
/// in the spirit of 3.5.5 O1 and O1b:
///
/// - a file whose first bytes are the RAR 5 signature is a RAR 5 archive,
///   and a RAR 4 family record in it is never its own;
/// - a record is own when no RAR 1.5 to 4.x signature stands anywhere
///   between file byte 1 and its header. A carried record always stands
///   behind the signature its own archive begins with, which is past the
///   outer file's byte 0; so this takes an own record whose first sector
///   (signature and main header included) is destroyed, which the
///   reference mends (spec L 3.7, `first-sector-after-signature`);
/// - where such a signature does stand, the record is own when the block
///   chain, walked from a RAR 1.5 to 4.x signature at file byte 0,
///   reaches its header;
/// - and otherwise only when the tag of its sector 0 fits the file's
///   first 512 bytes as they stand. A carried record's sector 0 is the
///   inner archive's first bytes, which begin with the inner signature
///   and so never stand at the outer file's byte 0.
///
/// What this refuses that the reference may mend: an own record with a
/// RAR 4 signature somewhere in front of it past byte 0 (a module in
/// front, or a stored RAR 4 archive) that is reached neither by a sound
/// chain from byte 0 nor with its sector 0 whole. The specification
/// does not yet say whose such a record is.
pub(crate) fn scan(src: &dyn RangeSource) -> Result<LegacyRecord> {
    let mut signature = [0u8; RAR5_SIGNATURE.len()];
    if read_at_most(src, 0, &mut signature)? == signature.len() && signature == RAR5_SIGNATURE {
        return Err(Error::new(ErrorKind::Recovery(RecoveryFailure::NoRecord)));
    }
    let walk = walk_chain(src)?;
    if let Some(record) = walk.protect {
        if walk.from_byte_0 || own_without_the_chain(src, &record)? {
            return Ok(record);
        }
    }
    if let Some(record) = scan_protect(src, walk.protect.map(|r| r.header_at))? {
        return Ok(record);
    }
    match walk.subblock {
        Subblock::Record(record) => {
            if walk.from_byte_0 || own_without_the_chain(src, &record)? {
                return Ok(record);
            }
        }
        // A record was there and its fields are out of bounds: refused,
        // and nothing else in the volume is one (spec L section 4).
        Subblock::Refused => {
            return Err(Error::new(ErrorKind::Recovery(
                RecoveryFailure::RecoveryDamaged,
            )))
        }
        Subblock::None => {}
    }
    // The walk did not reach an own record: a damaged signature, main
    // header or member header stops it, and the reference then "finds it
    // by searching" (spec L 3.7, `first-sector-after-signature`). The
    // search here is for the `RR` subblock's header itself, by its own
    // marks, and takes what the walk would have taken.
    match scan_subblock(src)? {
        Some(record) => Ok(record),
        None => Err(Error::new(ErrorKind::Recovery(RecoveryFailure::NoRecord))),
    }
}

/// Whether `record` is the file's own by the two tests of [`scan`] that
/// need no block chain: no RAR 1.5 to 4.x signature between byte 1 and
/// its header, or its sector 0 fitting.
fn own_without_the_chain(src: &dyn RangeSource, record: &LegacyRecord) -> Result<bool> {
    Ok(!signature_between(src, 1, record.header_at)? || sector_0_fits(src, record)?)
}

/// Whether a RAR 1.5 to 4.x signature begins in `from..to`, read in
/// overlapping windows of 1 MiB.
fn signature_between(src: &dyn RangeSource, from: u64, to: u64) -> Result<bool> {
    let overlap = RAR4_SIGNATURE.len() - 1;
    let mut window = vec![0u8; 1 << 20];
    let mut at = from;
    while at < to {
        let want = (to - at + overlap as u64).min(window.len() as u64) as usize;
        let got = read_at_most(src, at, &mut window[..want])?;
        if let Some(hit) = memchr::memmem::find(&window[..got], &RAR4_SIGNATURE) {
            if at + (hit as u64) < to {
                return Ok(true);
            }
        }
        if got <= overlap {
            break;
        }
        at += (got - overlap) as u64;
    }
    Ok(false)
}

/// Whether the stored tag of `record`'s sector 0 fits the file's first
/// sector as it stands (spec L 3.7's tag, the file counted from byte 0).
fn sector_0_fits(src: &dyn RangeSource, record: &LegacyRecord) -> Result<bool> {
    let mut stored = [0u8; 2];
    if read_at_most(src, record.data_at, &mut stored)? < stored.len() {
        return Ok(false);
    }
    Ok(tag(&read_sector(src, record, 0)?) == u16::from_le_bytes(stored))
}

/// What the block chain walk finds.
struct Walk {
    /// The walk began at a RAR 1.5 to 4.x signature at file byte 0.
    from_byte_0: bool,
    /// The first RAR 3.x `RR` subblock it met, if any.
    subblock: Subblock,
    /// The first RAR 2.x protect block it met, if any.
    protect: Option<LegacyRecord>,
}

/// What the walk for a RAR 3.x `RR` subblock ends with.
enum Subblock {
    Record(LegacyRecord),
    /// A subblock that is the record by its name or its mark, its fields
    /// out of the bounds of spec L section 4.
    Refused,
    None,
}

/// The RAR 2.x protect header, found by its own eight-byte mark.
///
/// The mark sits at offset 18 of a 26-byte header whose type byte is 0x78,
/// and the header's data size must be exactly `2n + 512r` for the counts it
/// declares - which no other block satisfies by accident.
///
/// A candidate is taken only when it is the file's own (see [`scan`]):
/// its sector 0 fits; `reached` is the header the chain walk already
/// judged, which is not judged again.
fn scan_protect(src: &dyn RangeSource, reached: Option<u64>) -> Result<Option<LegacyRecord>> {
    let volume = length(src)?;
    let mut window = vec![0u8; 1 << 20];
    let mut at = 0u64;
    while at < volume {
        let got = read_at_most(src, at, &mut window)?;
        if got < PROTECT_MARK.len() {
            break;
        }
        let mut search = 0usize;
        while let Some(hit) = memchr::memmem::find(&window[search..got], &PROTECT_MARK) {
            let mark = at + (search + hit) as u64;
            search += hit + 1;
            let Some(header_at) = mark.checked_sub(18) else {
                continue;
            };
            let mut head = [0u8; PROTECT_HEADER as usize];
            if read_at_most(src, header_at, &mut head)? < head.len() {
                continue;
            }
            if head[2] != PROTECT_TYPE
                || u16::from_le_bytes([head[5], head[6]]) != PROTECT_HEADER as u16
            {
                continue;
            }
            let data_len = u64::from(u32::from_le_bytes(head[7..11].try_into().expect("four")));
            let parity = u64::from(u16::from_le_bytes([head[12], head[13]]));
            let sectors = u64::from(u32::from_le_bytes(head[14..18].try_into().expect("four")));
            let record = LegacyRecord {
                header_at,
                data_at: header_at + PROTECT_HEADER,
                sectors,
                parity,
                area: data_len,
            };
            if Some(header_at) != reached
                && protect_in_bounds(&record, volume)
                && own_without_the_chain(src, &record)?
            {
                return Ok(Some(record));
            }
        }
        at += (got - (PROTECT_MARK.len() - 1)) as u64;
    }
    Ok(None)
}

/// A protect header's counts, as [`scan_protect`] and the walk check them:
/// the data size must be exactly `2n + 512r` for the counts it declares,
/// which no other block satisfies by accident.
fn protect_in_bounds(record: &LegacyRecord, volume: u64) -> bool {
    record.parity >= 1
        && record.sectors >= 1
        && record.sectors <= record.header_at.div_ceil(SECTOR)
        && record.data_len() == record.area
        && record.data_at.checked_add(record.area) <= Some(volume)
}

/// The RAR 3.x `RR` subblock and the RAR 2.x protect block, found by
/// walking the block chain.
///
/// The walk reads only what spec L needs of a RAR 1.5 to 4.x block header:
/// its type, its flags, its own length and the length of the data area that
/// follows it. It is self-checking - every header carries a CRC16, which
/// spec L section 1 states is the low 16 bits of this package's CRC32 - so
/// a header the walk lands on out of step is rejected rather than followed.
/// Spec F owns the full header layout; when it lands, `repair_inline` on a
/// readable archive should use its walk and keep this one for the damaged
/// case.
fn walk_chain(src: &dyn RangeSource) -> Result<Walk> {
    let volume = length(src)?;
    let Some(start) = signature_at(src, volume)? else {
        return Ok(Walk {
            from_byte_0: false,
            subblock: Subblock::None,
            protect: None,
        });
    };
    let mut protect: Option<LegacyRecord> = None;
    let mut refused = false;
    let mut at = start + RAR4_SIGNATURE.len() as u64;
    let mut head = [0u8; 36];
    // Checked: a header's high size half may carry `at` to the top of a
    // `u64`, and a source may declare a length that far.
    while at.checked_add(7).is_some_and(|end| end <= volume) {
        let got = read_at_most(src, at, &mut head)?;
        if got < 7 {
            break;
        }
        let kind = head[2];
        let flags = u16::from_le_bytes([head[3], head[4]]);
        let size = u64::from(u16::from_le_bytes([head[5], head[6]]));
        if size < 7 || at.checked_add(size).is_none_or(|end| end > volume) {
            break;
        }
        let Some(data_len) = data_length(&head[..got], kind, flags, size) else {
            break;
        };
        if !header_checksum_holds(src, at, size)? {
            break;
        }
        if kind == PROTECT_TYPE && size == PROTECT_HEADER && protect.is_none() {
            let mut head = [0u8; PROTECT_HEADER as usize];
            read_exact_at(src, at, &mut head)?;
            if head[18..26] == PROTECT_MARK {
                let record = LegacyRecord {
                    header_at: at,
                    data_at: at + PROTECT_HEADER,
                    sectors: u64::from(u32::from_le_bytes(head[14..18].try_into().expect("four"))),
                    parity: u64::from(u16::from_le_bytes([head[12], head[13]])),
                    area: data_len,
                };
                if protect_in_bounds(&record, volume) {
                    protect = Some(record);
                }
            }
        }
        // Spec F 3.3.2 G1: a subblock has its data area whatever flag
        // 0x8000 says.
        if kind == SUBBLOCK_TYPE {
            match rr_fields(src, at, size, flags)? {
                RrFields::NotTheRecord => {}
                RrFields::Stated {
                    parity,
                    sectors,
                    last_four,
                } => {
                    let record = LegacyRecord {
                        header_at: at,
                        data_at: at + size,
                        sectors,
                        parity,
                        area: data_len,
                    };
                    if rr_in_bounds(&record, last_four, volume) {
                        return Ok(Walk {
                            from_byte_0: start == 0,
                            subblock: Subblock::Record(record),
                            protect,
                        });
                    }
                    refused = true;
                }
            }
        }
        let Some(next) = at.checked_add(size).and_then(|n| n.checked_add(data_len)) else {
            break;
        };
        if next <= at {
            break;
        }
        at = next;
    }
    Ok(Walk {
        from_byte_0: start == 0,
        subblock: if refused {
            Subblock::Refused
        } else {
            Subblock::None
        },
        protect,
    })
}

/// What a subblock header says of being the recovery record.
enum RrFields {
    /// Neither named `RR` nor carrying the mark.
    NotTheRecord,
    /// The record, by its name or by its mark, and the three fields its
    /// header states: `r`, `n`, and the four bytes after `n`.
    Stated {
        parity: u64,
        sectors: u64,
        last_four: u32,
    },
}

/// The fields of the subblock header at `at`, if it is the recovery
/// record: named `RR`, or carrying the mark `Protect+` after its name
/// (spec L 3.7: the reference finds the record under another name when
/// the mark is there, and without the mark when the name is there).
///
/// A subblock header has the file header's layout: the name's length is
/// the two bytes at offset 26, and the name starts at 32, or at 40 when
/// the header carries the high halves of its sizes. After the name stand
/// the mark, then `r` and `n` as 4 bytes each, then 4 bytes. Nothing else
/// of the header is read here: not its method, its version, its checksum
/// of the data area nor its unpacked size.
fn rr_fields(src: &dyn RangeSource, at: u64, size: u64, flags: u16) -> Result<RrFields> {
    let mut head = vec![0u8; size as usize];
    read_exact_at(src, at, &mut head)?;
    Ok(rr_fields_in(&head, flags))
}

/// [`rr_fields`] over the header's bytes, `head` being the whole header
/// (its declared size) or at least as much of it as the fields need.
fn rr_fields_in(head: &[u8], flags: u16) -> RrFields {
    let name_at: usize = if flags & HIGH_SIZES != 0 { 40 } else { 32 };
    let Some(name_len) = head.get(26..28) else {
        return RrFields::NotTheRecord;
    };
    let name_len = usize::from(u16::from_le_bytes([name_len[0], name_len[1]]));
    let fields_at = name_at + name_len;
    let Some(fields) = head.get(fields_at..fields_at + SUBBLOCK_FIELDS as usize) else {
        return RrFields::NotTheRecord;
    };
    let named = head.get(name_at..fields_at) == Some(&SUBBLOCK_NAME[..]);
    if !named && fields[..8] != SUBBLOCK_MARK {
        return RrFields::NotTheRecord;
    }
    let four = |from: usize| u32::from_le_bytes(fields[from..from + 4].try_into().expect("four"));
    RrFields::Stated {
        parity: u64::from(four(8)),
        sectors: u64::from(four(12)),
        last_four: four(16),
    }
}

/// Spec L section 4, the row of the `RR` fields, and 3.7's bounds on where
/// the record's header may begin; and the data area whole in the file,
/// which is this reader's own bound (a file cut inside the record was not
/// measured).
fn rr_in_bounds(record: &LegacyRecord, last_four: u32, volume: u64) -> bool {
    record.parity >= 1
        && record.sectors >= 1
        && last_four == 0
        && 2 * record.sectors <= record.area
        && record.header_at > SECTOR * (record.sectors - 1)
        && record.header_at <= SECTOR * record.sectors + SECTOR
        && record.data_at.checked_add(record.area) <= Some(volume)
}

/// The length of the data area after a block header whose first bytes are
/// `head` (at least 11 of them, or 36 where the high half is read), its
/// declared size `size`; `None` when the header is too short to hold the
/// field it needs.
///
/// Spec F 3.3.2 G1: a file block (0x74) and a subblock (0x7A) carry the
/// packed size at offset 7 whatever flag 0x8000 says, and it is the data
/// length; G2: any other block has one there only under flag 0x8000. The
/// high half at offset 32 (flag 0x0100, spec F 3.3.6) counts too: a walk
/// that steps by the low half alone lands inside the data of any member of
/// 4 GiB or more.
fn data_length(head: &[u8], kind: u8, flags: u16, size: u64) -> Option<u64> {
    let own_size = matches!(kind, FILE_TYPE | SUBBLOCK_TYPE);
    if !own_size && flags & DATA_AREA_FOLLOWS == 0 {
        return Some(0);
    }
    if own_size && size < 11 {
        return None;
    }
    let low = u64::from(u32::from_le_bytes(head.get(7..11)?.try_into().ok()?));
    if own_size && flags & HIGH_SIZES != 0 {
        if size < 36 {
            return None;
        }
        let high = u64::from(u32::from_le_bytes(head.get(32..36)?.try_into().ok()?));
        return Some(high << 32 | low);
    }
    Some(low)
}

/// The longest block header the family can declare: its size is 16 bits.
const LONGEST_HEADER: usize = u16::MAX as usize;

/// The RAR 3.x `RR` subblock, found by searching the volume for its header
/// rather than by walking to it (spec L 3.7: the reference finds a record
/// whose first sector is damaged "by searching").
///
/// A candidate is a header of type 0x7A named `RR` or carrying the mark
/// `Protect+` after its name, exactly what the walk takes ([`rr_fields`]),
/// whose own checksum holds (spec L 3.7: "must be right, as for any
/// block"), whose fields are within the bounds of [`rr_in_bounds`] and
/// which is the file's own ([`own_without_the_chain`]). The first such
/// header in the file is the record.
///
/// The volume is read in windows that overlap by the longest header the
/// family can declare, and a candidate is judged only in the window where
/// it begins before the overlap, so every header is judged in memory and
/// once. What one candidate costs before its checksum is read is a few
/// byte compares: the type byte, the name or the mark.
fn scan_subblock(src: &dyn RangeSource) -> Result<Option<LegacyRecord>> {
    let volume = length(src)?;
    let step = 1usize << 20;
    let mut window = vec![0u8; step + LONGEST_HEADER];
    let mut at = 0u64;
    while at < volume {
        let got = read_at_most(src, at, &mut window)?;
        if got == 0 {
            break;
        }
        let last = got < window.len();
        let starts = if last { got } else { step };
        let seen = &window[..got];
        // A header beginning at `start` has its type byte at `start + 2`;
        // the headers judged here are those that begin in `0..starts`.
        let types_end = (starts + 2).min(got);
        let mut from = 2usize;
        while from < types_end {
            let Some(hit) = memchr::memchr(SUBBLOCK_TYPE, &seen[from..types_end]) else {
                break;
            };
            let start = from + hit - 2;
            from += hit + 1;
            if let Some(record) = subblock_at(src, seen, start, at, volume)? {
                return Ok(Some(record));
            }
        }
        if last {
            break;
        }
        at += step as u64;
    }
    Ok(None)
}

/// The record whose header begins at `start` in `seen` (file offset `base
/// + start`), if it is one [`scan_subblock`] takes.
fn subblock_at(
    src: &dyn RangeSource,
    seen: &[u8],
    start: usize,
    base: u64,
    volume: u64,
) -> Result<Option<LegacyRecord>> {
    let Some(common) = seen.get(start..start + 7) else {
        return Ok(None);
    };
    let flags = u16::from_le_bytes([common[3], common[4]]);
    let size = usize::from(u16::from_le_bytes([common[5], common[6]]));
    let Some(head) = seen.get(start..start + size) else {
        return Ok(None);
    };
    let RrFields::Stated {
        parity,
        sectors,
        last_four,
    } = rr_fields_in(head, flags)
    else {
        return Ok(None);
    };
    if !checksum_holds(head) {
        return Ok(None);
    }
    let Some(area) = data_length(head, SUBBLOCK_TYPE, flags, size as u64) else {
        return Ok(None);
    };
    let header_at = base + start as u64;
    let record = LegacyRecord {
        header_at,
        data_at: header_at + size as u64,
        sectors,
        parity,
        area,
    };
    if !rr_in_bounds(&record, last_four, volume) || !own_without_the_chain(src, &record)? {
        return Ok(None);
    }
    Ok(Some(record))
}

/// A RAR 1.5 to 4.x signature at or near the volume's start.
fn signature_at(src: &dyn RangeSource, volume: u64) -> Result<Option<u64>> {
    let want = SIGNATURE_SCAN.min(volume) as usize + RAR4_SIGNATURE.len();
    let mut head = vec![0u8; want];
    let got = read_at_most(src, 0, &mut head)?;
    Ok(memchr::memmem::find(&head[..got], &RAR4_SIGNATURE).map(|at| at as u64))
}

/// A block header's own CRC16: the low 16 bits of the CRC32 of its bytes
/// from offset 2, up to its declared length or, for a header that embeds
/// an old comment block, up to where that block begins (spec F 3.3.1 F3:
/// the reader's own span).
fn header_checksum_holds(src: &dyn RangeSource, at: u64, size: u64) -> Result<bool> {
    let mut head = vec![0u8; size as usize];
    read_exact_at(src, at, &mut head)?;
    Ok(checksum_holds(&head))
}

/// [`header_checksum_holds`] over the header's bytes, `head` being the
/// whole header as declared.
fn checksum_holds(head: &[u8]) -> bool {
    let Ok(common) = crate::read::rar4::parse_common(head) else {
        return false;
    };
    let end = crate::read::rar4::checksum_end(head, &common);
    let mut hasher = Crc32::new();
    hasher.update(&head[2..end]);
    hasher.finish() as u16 == u16::from_le_bytes([head[0], head[1]])
}

/// The data area for `protected` at `percent`: the tags, then the parity
/// sectors (spec L 3.7's encode).
pub(crate) fn build(protected: &[u8], percent: u32) -> Result<(Vec<u8>, LegacyRecord)> {
    let mut encoder = LegacyEncoder::new(protected.len() as u64, percent);
    encoder.push(protected);
    Ok(encoder.finish())
}

/// The same data area as [`build`], from the protected bytes fed IN ORDER
/// in pieces of any length, so a writer that can read its volume back
/// need not hold it (spec L 3.7's encode; the writer's side is spec G
/// 3.11).
///
/// The record is sized by the protected length, which the caller states
/// first: the tags and the parity class of a sector (`index % parity`)
/// both follow from it. What this holds is the data area itself, `2n +
/// 512r` bytes, and one sector: the record, never the archive.
pub(crate) struct LegacyEncoder {
    record: LegacyRecord,
    out: Vec<u8>,
    sector: [u8; SECTOR as usize],
    filled: usize,
    index: u64,
}

impl LegacyEncoder {
    /// An encoder for `length` protected bytes at `percent`.
    pub(crate) fn new(length: u64, percent: u32) -> LegacyEncoder {
        let sectors = length.div_ceil(SECTOR).max(1);
        let parity = ((sectors * u64::from(percent)) / 100).clamp(1, sectors);
        let mut record = LegacyRecord {
            header_at: length,
            data_at: length,
            sectors,
            parity,
            area: 0,
        };
        record.area = record.data_len();
        LegacyEncoder {
            out: vec![0u8; record.data_len() as usize],
            record,
            sector: [0u8; SECTOR as usize],
            filled: 0,
            index: 0,
        }
    }

    /// Feed the next protected bytes.
    pub(crate) fn push(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let take = (self.sector.len() - self.filled).min(data.len());
            self.sector[self.filled..self.filled + take].copy_from_slice(&data[..take]);
            self.filled += take;
            data = &data[take..];
            if self.filled == self.sector.len() {
                self.absorb();
            }
        }
    }

    /// The tag and parity class of the sector now full, zero padded past
    /// what was fed.
    fn absorb(&mut self) {
        self.sector[self.filled..].fill(0);
        let (tags, rows) = self.out.split_at_mut(2 * self.record.sectors as usize);
        let at = 2 * self.index as usize;
        tags[at..at + 2].copy_from_slice(&tag(&self.sector).to_le_bytes());
        let class = (self.index % self.record.parity) as usize * SECTOR as usize;
        for (d, s) in rows[class..class + SECTOR as usize]
            .iter_mut()
            .zip(&self.sector)
        {
            *d ^= *s;
        }
        self.index += 1;
        self.filled = 0;
    }

    /// The data area, once every protected byte has been fed. A last
    /// partial sector is padded; an empty prefix still has its one sector.
    pub(crate) fn finish(mut self) -> (Vec<u8>, LegacyRecord) {
        debug_assert!(
            self.index * SECTOR + self.filled as u64 == self.record.header_at,
            "fed a different length than was stated"
        );
        while self.index < self.record.sectors {
            self.absorb();
        }
        (self.out, self.record)
    }
}

/// Repair `src` from `record` into `out`.
pub(crate) fn repair(
    src: &dyn RangeSource,
    record: &LegacyRecord,
    policy: &MemoryPolicy,
    out: &mut dyn Write,
) -> Result<RepairReport> {
    // The record's own data area is what the repair works from, so its
    // length as it lies is charged before any of it is read (spec L
    // section 4).
    let needed = record.area;
    if needed > policy.repair_limit {
        return Err(Error::new(ErrorKind::LimitExceeded {
            resource: Resource::RepairWork,
            needed,
            limit: policy.repair_limit,
        }));
    }
    // Bytes of the data area past `2n + 512r` are not read (spec L 3.7).
    // A length past `usize` (a 32-bit target under a limit raised past
    // 4 GiB) is refused, where a cast cut it to the wrong buffer.
    let area_len = needed.min(record.data_len());
    let over = |needed: u64| {
        Error::new(ErrorKind::LimitExceeded {
            resource: Resource::RepairWork,
            needed,
            limit: policy.repair_limit,
        })
    };
    let mut area = vec![0u8; usize::try_from(area_len).map_err(|_| over(area_len))?];
    read_exact_at(src, record.data_at, &mut area)?;
    let (tags, rows) = area.split_at(2 * record.sectors as usize);

    let mut damaged: Vec<u64> = Vec::new();
    for index in 0..record.sectors {
        let at = 2 * index as usize;
        let stored = u16::from_le_bytes([tags[at], tags[at + 1]]);
        if stored != tag(&read_sector(src, record, index)?) {
            damaged.push(index);
        }
    }
    if damaged.is_empty() {
        drop(area);
        let block = copy_block(policy, 0);
        copy_through(src, &[], out, block)?;
        return Ok(RepairReport {
            peak_working_memory: area_len.max(block as u64),
            ..RepairReport::default()
        });
    }
    // Two damaged sectors of one congruence class cancel in that class's
    // parity, and nothing else holds either of them.
    let mut classes: Vec<u64> = damaged.iter().map(|i| i % record.parity).collect();
    classes.sort_unstable();
    let distinct = {
        let mut c = classes.clone();
        c.dedup();
        c.len()
    };
    if distinct != classes.len() {
        return Err(Error::new(ErrorKind::Recovery(
            RecoveryFailure::TooManyMissing {
                missing: damaged.len() as u32,
                available: distinct as u32,
            },
        )));
    }

    // Rebuilt sectors are held beside the data area until the copy, so
    // they are charged with it: a repair whose area alone fits the limit
    // could hold up to that much again in patches (spec L 3.8, working
    // memory fits `repair_limit`).
    let mut patches: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut patched = 0u64;
    let mut failed = false;
    let mut rebuilt = false;
    for &index in &damaged {
        // The class's parity sector is the 512 bytes of the data area
        // from `2n + 512c`, or as many of them as the area holds: none,
        // where `r` puts it outside, and the sector is then not rebuilt.
        let class = index % record.parity;
        let covered: &[u8] = class
            .checked_mul(SECTOR)
            .and_then(|from| usize::try_from(from).ok())
            .filter(|from| *from < rows.len())
            .map_or(&[], |from| {
                &rows[from..rows.len().min(from + SECTOR as usize)]
            });
        if covered.is_empty() {
            failed = true;
            continue;
        }
        // The bytes the parity sector covers are the parity XOR every
        // other sector of the class; the bytes it does not cover are the
        // sector's own as found.
        let mut sector = read_sector(src, record, index)?;
        sector[..covered.len()].copy_from_slice(covered);
        let mut other = class;
        while other < record.sectors {
            if other != index {
                let bytes = read_sector(src, record, other)?;
                for (d, s) in sector[..covered.len()].iter_mut().zip(&bytes) {
                    *d ^= *s;
                }
            }
            match other.checked_add(record.parity) {
                Some(next) => other = next,
                None => break,
            }
        }
        let at = 2 * index as usize;
        if tag(&sector) != u16::from_le_bytes([tags[at], tags[at + 1]]) {
            failed = true;
            continue;
        }
        rebuilt = true;
        // Only the sector's real bytes are written back: the last sector
        // is partial, and its padding is not part of the archive.
        let start = index * SECTOR;
        let real = record.protected().saturating_sub(start).min(SECTOR) as usize;
        if real > 0 {
            let held = area_len + patched + real as u64;
            if held > policy.repair_limit {
                return Err(over(held));
            }
            patches.push((start, sector[..real].to_vec()));
            patched += real as u64;
        }
    }
    // The area is done with before the copy, whose buffer takes what the
    // patches leave of the limit.
    drop(area);
    patches.sort_by_key(|p| p.0);
    let block = copy_block(policy, patched);
    copy_through(src, &patches, out, block)?;
    Ok(RepairReport {
        rebuilt: if rebuilt { vec![0] } else { Vec::new() },
        failed: if failed { vec![0] } else { Vec::new() },
        peak_working_memory: (area_len + patched).max(patched + block as u64),
    })
}

/// The copy buffer [`copy_through`] may hold beside `held` bytes: what
/// `repair_limit` leaves, at most 1 MiB and at least one byte.
fn copy_block(policy: &MemoryPolicy, held: u64) -> usize {
    policy.repair_limit.saturating_sub(held).clamp(1, 1 << 20) as usize
}

/// Copy `src` to `out` through a buffer of `block` bytes, substituting
/// each patch in place.
///
/// Every byte up to the source's final length is copied or the copy is
/// [`ErrorKind::Truncated`]: a source that ends before the length it
/// declared (API 3.1) used to stop the copy quietly and leave a short
/// file reported as mended.
fn copy_through(
    src: &dyn RangeSource,
    patches: &[(u64, Vec<u8>)],
    out: &mut dyn Write,
    block: usize,
) -> Result<()> {
    let volume = length(src)?;
    let mut buf = vec![0u8; block.max(1)];
    let mut at = 0u64;
    for (start, bytes) in patches {
        copy_range(src, &mut buf, &mut at, *start, out)?;
        out.write_all(bytes).map_err(Error::caller)?;
        at += bytes.len() as u64;
    }
    copy_range(src, &mut buf, &mut at, volume, out)
}

/// Copy `src` from `*at` up to `to` through `buf`, every byte or
/// [`ErrorKind::Truncated`].
fn copy_range(
    src: &dyn RangeSource,
    buf: &mut [u8],
    at: &mut u64,
    to: u64,
    out: &mut dyn Write,
) -> Result<()> {
    while *at < to {
        let want = (to - *at).min(buf.len() as u64) as usize;
        read_exact_at(src, *at, &mut buf[..want])?;
        out.write_all(&buf[..want]).map_err(Error::caller)?;
        *at += want as u64;
    }
    Ok(())
}

/// A header whose high size half carries the walk to the top of a `u64`
/// (review item 6.3): the walk stops there instead of overflowing.
#[cfg(test)]
mod walk_at_the_top {
    use super::*;

    /// The bytes given, then zeros, declaring a length of `u64::MAX`.
    struct Endless(Vec<u8>);

    impl RangeSource for Endless {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            let have = usize::try_from(offset)
                .ok()
                .and_then(|at| self.0.get(at..))
                .unwrap_or(&[]);
            let n = have.len().min(buf.len());
            buf[..n].copy_from_slice(&have[..n]);
            buf[n..].fill(0);
            Ok(buf.len())
        }
        fn available(&self) -> u64 {
            u64::MAX
        }
        fn len(&self) -> Option<u64> {
            Some(u64::MAX)
        }
    }

    #[test]
    fn a_file_header_sized_to_the_top_of_a_u64_ends_the_walk() {
        let mut file = RAR4_SIGNATURE.to_vec();
        let at = file.len() as u64;
        let mut block = [0u8; 36];
        block[2] = FILE_TYPE;
        block[3..5].copy_from_slice(&(DATA_AREA_FOLLOWS | HIGH_SIZES).to_le_bytes());
        block[5..7].copy_from_slice(&36u16.to_le_bytes());
        // The next block would start 4 bytes short of the top.
        let data_len = u64::MAX - 3 - at - 36;
        block[7..11].copy_from_slice(&(data_len as u32).to_le_bytes());
        block[32..36].copy_from_slice(&((data_len >> 32) as u32).to_le_bytes());
        let crc = crate::checksum::crc32(&block[2..]) as u16;
        block[..2].copy_from_slice(&crc.to_le_bytes());
        file.extend_from_slice(&block);
        let walk = walk_chain(&Endless(file)).unwrap();
        assert!(matches!(walk.subblock, Subblock::None));
        assert!(walk.protect.is_none());
    }
}
