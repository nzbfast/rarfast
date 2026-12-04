//! Which members continue a solid chain, and that a chain survives a
//! change in the declared dictionary (spec F 3.6.2 D1, D2, D12; 3.6.3
//! items 1 and 2).
//!
//! **The archives.** `solid_dictionary_and_bit/s5-md128k.rar` and
//! `s5-md1m.rar` are GENUINE: rar 7.23 for macOS (arm64), `rar a -m3 -s
//! -ma5 -qo-` with `-md128k` and `-md1m`, over six text files of about
//! 62 KB that share most of their words, so every member after the first
//! is packed as matches into the ones before it (`make.sh` beside them).
//! `r393_solid.rar` (unpack version 29) is the genuine archive kept under
//! `specs/vectors-F/evidence-06oct/solid/s4-v29b-base/`; DOS RAR 2.50's
//! `d250_sol.rar` (version 20) and DOS RAR 1.55's `d155_sol.rar` (version
//! 15) are read from the legacy corpus at run time and patched the same
//! way, by the layouts of spec F 3.2 and 3.3 alone. Every arm changes one
//! header field and re-makes that header's checksum, nothing else.
//!
//! **What the reference said** (unrar 7.23 for macOS, 9 Nov 2026, both
//! streams read):
//!
//! - the RAR 5 archive with the main archive flag 0x0004 cleared: `All
//!   OK`, exit 0. So did `r393_solid.rar` with its flag 0x0008 cleared.
//!   The vectors-F tables record the same for version 20
//!   (`s4-v20-archive-flag-clear`) and, for version 15, seven checksum
//!   errors, every compressed member after the first
//!   (`s4-v15-archive-flag-clear`, `s4-v15-bits-set-archive-flag-clear`).
//! - one later member's dictionary field changed, its header checksum
//!   re-made: raised from 128 KiB to 256 KiB, `All OK`; the first member
//!   raised to 1 MiB with the rest at 128 KiB, `All OK`; a member of the
//!   1 MiB archive lowered to 128 KiB, `All OK`.
//! - a LATER member raised from 128 KiB to 1 MiB: `Not enough memory` on
//!   stderr at that member, exit 8. Spec F 3.6.3 item 2 requires the
//!   state to survive the change and D12 records it surviving, so the
//!   reader follows the specification there and decodes every member
//!   (`a_later_member_raised_past_the_floor_continues_the_chain`); the
//!   difference from the reference is reported, not matched.
//!
//! Every arm is read through `extract` at one worker and at the default
//! width, and through `extract_parallel`. The archives are 31 KB; the
//! reads hold the decoder's ordinary working memory for a 1 MiB
//! dictionary at most.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rarkit::{
    extract, extract_parallel, Disposition, ErrorKind, MemberInfo, MemberOutcome, MemoryPolicy,
    ParallelSink, RangeSource, ReadOptions, Resource, Result, Sink,
};

const S5_128K: &[u8] = include_bytes!("solid_dictionary_and_bit/s5-md128k.rar");
const S5_1M: &[u8] = include_bytes!("solid_dictionary_and_bit/s5-md1m.rar");
const R393: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../specs/vectors-F/evidence-06oct/solid/s4-v29b-base/x.rar"
));

fn legacy(name: &str) -> Vec<u8> {
    let path = PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/legacy/archives"
    ))
    .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

// ---- spec F 3.2's layout: enough of it to find and rewrite two fields ----

fn vint(b: &[u8], mut at: usize) -> (u64, usize) {
    let (mut value, mut shift) = (0u64, 0);
    loop {
        let byte = b[at];
        at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            return (value, at);
        }
    }
}

/// One RAR 5 header: where it starts, where its checksummed span ends,
/// its type, and where its type specific fields begin.
struct Head {
    start: usize,
    end: usize,
    kind: u64,
    fields: usize,
}

fn heads(a: &[u8]) -> Vec<Head> {
    assert_eq!(&a[..8], b"Rar!\x1a\x07\x01\x00");
    let mut out = Vec::new();
    let mut at = 8;
    while at < a.len() {
        let (size, body) = vint(a, at + 4);
        let end = body + size as usize;
        let (kind, k) = vint(a, body);
        let (flags, mut k) = vint(a, k);
        let mut data = 0;
        if flags & 1 != 0 {
            k = vint(a, k).1;
        }
        if flags & 2 != 0 {
            (data, k) = vint(a, k);
        }
        out.push(Head {
            start: at,
            end,
            kind,
            fields: k,
        });
        if kind == 5 {
            break;
        }
        at = end + data as usize;
    }
    out
}

fn recrc5(a: &mut [u8], head: &Head) {
    let crc = crc32fast::hash(&a[head.start + 4..head.end]);
    a[head.start..head.start + 4].copy_from_slice(&crc.to_le_bytes());
}

/// The compression information of a file header: where its vint starts
/// and ends, its value, and the member's name.
fn compression(a: &[u8], head: &Head) -> (usize, usize, u64, String) {
    let (flags, k) = vint(a, head.fields);
    let k = vint(a, k).1; // unpacked size
    let mut start = vint(a, k).1; // attributes
    if flags & 2 != 0 {
        start += 4;
    }
    if flags & 4 != 0 {
        start += 4;
    }
    let (ci, end) = vint(a, start);
    let k = vint(a, end).1; // host OS
    let (len, k) = vint(a, k);
    let name = String::from_utf8(a[k..k + len as usize].to_vec()).expect("an ASCII name");
    (start, end, ci, name)
}

/// The RAR 5 archive with `name`'s dictionary power set to `power` (bits
/// 10 to 13 of its compression information, spec F 3.2.6), the vint kept
/// at its width.
fn with_dictionary(genuine: &[u8], name: &str, power: u64) -> Vec<u8> {
    let mut a = genuine.to_vec();
    let mut done = false;
    for head in heads(genuine) {
        if head.kind != 2 {
            continue;
        }
        let (start, end, ci, member) = compression(&a, &head);
        if member != name {
            continue;
        }
        let mut value = (ci & !(0xf << 10)) | (power << 10);
        for (n, slot) in a[start..end].iter_mut().enumerate() {
            let last = n + 1 == end - start;
            *slot = (value & 0x7f) as u8 | if last { 0 } else { 0x80 };
            value >>= 7;
        }
        assert_eq!(value, 0, "the power fits the vint as written");
        recrc5(&mut a, &head);
        done = true;
    }
    assert!(done, "{name} is a member");
    a
}

/// The RAR 5 archive with the main archive flag 0x0004 cleared.
fn rar5_flag_clear(genuine: &[u8]) -> Vec<u8> {
    let mut a = genuine.to_vec();
    let main = heads(genuine)
        .into_iter()
        .find(|h| h.kind == 1)
        .expect("a main header");
    assert_eq!(a[main.fields], 0x04, "solid as written, one byte of flags");
    a[main.fields] = 0;
    recrc5(&mut a, &main);
    a
}

/// An archive of the older container with main flag 0x0008 cleared (spec F
/// 3.3.1 and 3.3.4: the main header follows the 7 byte marker, and its
/// checksum is the low half of the CRC32 from its type byte on).
fn rar4_flag_clear(genuine: &[u8]) -> Vec<u8> {
    let mut a = genuine.to_vec();
    assert_eq!(&a[..7], b"Rar!\x1a\x07\x00");
    assert_eq!(a[9], 0x73, "the main header");
    let flags = u16::from_le_bytes([a[10], a[11]]);
    assert_eq!(flags & 0x0008, 0x0008, "solid as written");
    a[10..12].copy_from_slice(&(flags & !0x0008).to_le_bytes());
    let size = usize::from(u16::from_le_bytes([a[12], a[13]]));
    let end = 7 + if flags & 0x0002 != 0 { 13 } else { size };
    let crc = (crc32fast::hash(&a[9..end]) & 0xffff) as u16;
    a[7..9].copy_from_slice(&crc.to_le_bytes());
    a
}

// ---- the three reads ----

/// Each member's name, verdict and bytes, in the order closed.
type Got = Vec<(String, Option<bool>, Vec<u8>)>;

#[derive(Default)]
struct Keep(Got);

impl Sink for Keep {
    type Out = Vec<u8>;

    fn open(&mut self, member: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        if member.is_directory {
            return Ok(Disposition::Skip);
        }
        Ok(Disposition::Write(Vec::new()))
    }

    fn close(
        &mut self,
        member: &MemberInfo<'_>,
        out: Option<Vec<u8>>,
        outcome: &MemberOutcome,
    ) -> Result<()> {
        if !member.is_directory {
            self.0.push((
                String::from_utf8_lossy(member.name).into_owned(),
                outcome.checksum_ok,
                out.unwrap_or_default(),
            ));
        }
        Ok(())
    }
}

#[derive(Default)]
struct Shared(Mutex<Got>);

impl ParallelSink for Shared {
    type Out = Vec<u8>;

    fn open(&self, member: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        if member.is_directory {
            return Ok(Disposition::Skip);
        }
        Ok(Disposition::Write(Vec::new()))
    }

    fn close(
        &self,
        member: &MemberInfo<'_>,
        out: Option<Vec<u8>>,
        outcome: &MemberOutcome,
    ) -> Result<()> {
        if !member.is_directory {
            self.0.lock().expect("the sink's lock").push((
                String::from_utf8_lossy(member.name).into_owned(),
                outcome.checksum_ok,
                out.unwrap_or_default(),
            ));
        }
        Ok(())
    }
}

/// The routes every arm is read through, by name.
const ROUTES: [&str; 3] = ["extract -mt1", "extract default", "extract_parallel 4"];

fn read(archive: &[u8], route: &str, memory: Option<MemoryPolicy>) -> (Got, Option<rarkit::Error>) {
    let source: Arc<dyn RangeSource> = Arc::new(archive.to_vec());
    let mut options = ReadOptions::default();
    if let Some(memory) = memory {
        options = options.with_memory(memory);
    }
    match route {
        "extract -mt1" | "extract default" => {
            let workers = (route == "extract -mt1").then_some(1);
            let mut sink = Keep::default();
            let ended = extract(
                vec![source],
                &options.with_workers(workers),
                &mut sink,
                &mut (),
            );
            (sink.0, ended.err())
        }
        _ => {
            let sink = Shared::default();
            let ended = extract_parallel(vec![source], &options, &sink, 4);
            let mut got = sink.0.into_inner().expect("the sink's lock");
            // Closed in any order; the archive's own order is restored by
            // name, which is unique in every archive here.
            got.sort_by(|a, b| a.0.cmp(&b.0));
            (got, ended.err())
        }
    }
}

/// Every member of `arm` reads OK on every route, with the bytes the
/// genuine `base` gives.
fn all_ok(arm: &str, archive: &[u8], base: &[u8]) {
    for route in ROUTES {
        let (want, ended) = read(base, route, None);
        assert!(ended.is_none(), "the genuine base, {route}: {ended:?}");
        assert!(want.len() >= 2, "a chain to carry");
        assert!(
            want.iter().all(|(_, ok, _)| *ok == Some(true)),
            "the genuine base, {route}: {:?}",
            verdicts(&want)
        );
        let (got, ended) = read(archive, route, None);
        let at = format!("{arm}, {route}");
        assert!(ended.is_none(), "{at}: {ended:?}");
        assert_eq!(verdicts(&got), verdicts(&want), "{at}");
        for ((name, _, bytes), (_, _, true_bytes)) in got.iter().zip(&want) {
            assert!(bytes == true_bytes, "{at}: {name}'s bytes");
        }
    }
}

fn verdicts(got: &Got) -> Vec<(String, Option<bool>)> {
    got.iter().map(|(n, ok, _)| (n.clone(), *ok)).collect()
}

// ---- item 1: the dictionary ----

/// Spec F 3.6.3 item 2, D12: a later member that declares a larger
/// dictionary than the chain began with continues the chain. 256 KiB is
/// the format's window floor, so this arm changes the declared field and
/// nothing a distance can see; the reference tests it OK.
#[test]
fn a_later_member_raised_to_the_floor_continues_the_chain() {
    all_ok(
        "part2 raised to 256 KiB",
        &with_dictionary(S5_128K, "part2.txt", 1),
        S5_128K,
    );
}

/// The same past the floor, 128 KiB to 1 MiB: the chain's window must
/// GROW and keep what it holds. The reference answers "Not enough
/// memory" (exit 8) here; spec F 3.6.3 item 2 says the state survives
/// the change, and the reader follows the specification.
#[test]
fn a_later_member_raised_past_the_floor_continues_the_chain() {
    all_ok(
        "part2 raised to 1 MiB",
        &with_dictionary(S5_128K, "part2.txt", 3),
        S5_128K,
    );
    all_ok(
        "part5, the last, raised to 1 MiB",
        &with_dictionary(S5_128K, "part5.txt", 3),
        S5_128K,
    );
}

/// D12's arm `-a`: the FIRST member declares 1 MiB and the rest keep
/// 128 KiB, so every later member declares less than the chain holds.
#[test]
fn later_members_below_the_first_continue_the_chain() {
    all_ok(
        "part0 raised to 1 MiB",
        &with_dictionary(S5_128K, "part0.txt", 3),
        S5_128K,
    );
}

/// A member of a 1 MiB chain lowered to 128 KiB, and the members after
/// it back at 1 MiB: the chain loses nothing it held.
#[test]
fn a_later_member_lowered_continues_the_chain() {
    all_ok(
        "part2 lowered to 128 KiB",
        &with_dictionary(S5_1M, "part2.txt", 0),
        S5_1M,
    );
}

/// The window a chain needs is still checked against the caller's
/// ceiling (spec F 3.2.6.3, SPEC-H2 4.2): a member raised to 1 MiB under a
/// 512 KiB `max_window` is refused by name, never decoded in a smaller
/// window.
#[test]
fn a_raised_member_is_still_held_to_the_window_ceiling() {
    let archive = with_dictionary(S5_128K, "part2.txt", 3);
    let memory = MemoryPolicy {
        max_window: 512 << 10,
        ..MemoryPolicy::default()
    };
    for route in ROUTES {
        let (got, ended) = read(&archive, route, Some(memory));
        let at = format!("{route}: {:?}", verdicts(&got));
        match ended.as_ref().map(|e| e.kind()) {
            Some(ErrorKind::LimitExceeded {
                resource: Resource::Window,
                needed,
                limit,
            }) => {
                assert_eq!(*needed, 1 << 20, "{at}");
                assert_eq!(*limit, 512 << 10, "{at}");
            }
            other => panic!("{at}: ended {other:?}"),
        }
        assert!(
            !got.iter()
                .any(|(n, ok, _)| n == "part2.txt" && *ok == Some(true)),
            "{at}"
        );
    }
}

// ---- item 2: the member bit and the archive flag ----

/// Spec F 3.6.2 D1, 3.6.3 item 1: in RAR 5 the member bit alone decides,
/// and an archive whose main flag says it is not solid still has its
/// chains.
#[test]
fn rar5_member_bits_decide_with_the_archive_flag_clear() {
    all_ok(
        "RAR 5, archive flag clear",
        &rar5_flag_clear(S5_128K),
        S5_128K,
    );
}

/// The same for unpack version 29 (D1): `r393_solid.rar` with flag 0x0008
/// cleared.
#[test]
fn version_29_member_bits_decide_with_the_archive_flag_clear() {
    all_ok("r393, archive flag clear", &rar4_flag_clear(R393), R393);
}

/// The same for unpack version 20 (D1, `s4-v20-archive-flag-clear`).
#[test]
fn version_20_member_bits_decide_with_the_archive_flag_clear() {
    let genuine = legacy("d250_sol.rar");
    all_ok(
        "d250, archive flag clear",
        &rar4_flag_clear(&genuine),
        &genuine,
    );
}

/// Unpack version 15 is the other way round (D2, 3.6.3 item 1): the
/// ARCHIVE flag decides and the member bit is not read. With the flag
/// cleared every compressed member after the first is decoded afresh and
/// fails, the seven the reference names
/// (`s4-v15-archive-flag-clear`); the genuine archive reads whole.
#[test]
fn version_15_still_follows_the_archive_flag() {
    let genuine = legacy("d155_sol.rar");
    let archive = rar4_flag_clear(&genuine);
    let failing = [
        "TABLE.BIN",
        "ONE.DAT",
        "AUDIO.RAW",
        "BIG.TXT",
        "SUB/NESTED/DEEP.TXT",
        "HELLO.TXT",
        "SUB/SIB.TXT",
    ];
    for route in ROUTES {
        let (got, _) = read(&genuine, route, None);
        assert!(
            got.iter().all(|(_, ok, _)| *ok == Some(true)),
            "the genuine d155, {route}: {:?}",
            verdicts(&got)
        );
        let (got, _) = read(&archive, route, None);
        let at = format!("d155 flag clear, {route}: {:?}", verdicts(&got));
        for (name, ok, _) in &got {
            let name = name.replace('\\', "/");
            if failing.contains(&name.as_str()) {
                assert_ne!(*ok, Some(true), "{at}: {name}");
            } else {
                assert_eq!(*ok, Some(true), "{at}: {name}");
            }
        }
        assert_eq!(got.len(), 9, "{at}");
    }
}

/// Wants the one member named.
struct One(&'static str, Got);

impl Sink for One {
    type Out = Vec<u8>;

    fn open(&mut self, member: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        if member.name == self.0.as_bytes() {
            Ok(Disposition::Write(Vec::new()))
        } else {
            Ok(Disposition::Skip)
        }
    }

    fn close(
        &mut self,
        member: &MemberInfo<'_>,
        out: Option<Vec<u8>>,
        outcome: &MemberOutcome,
    ) -> Result<()> {
        if let Some(out) = out {
            self.1.push((
                String::from_utf8_lossy(member.name).into_owned(),
                outcome.checksum_ok,
                out,
            ));
        }
        Ok(())
    }
}

/// Spec F 3.6.3 item 5 with the archive flag clear: asked for the last
/// member alone, the reader still decodes the chain in front of it, the
/// head it skipped unread included, and delivers the true bytes.
#[test]
fn a_selection_behind_a_skipped_head_with_the_archive_flag_clear() {
    let archive = rar5_flag_clear(S5_128K);
    let (want, _) = read(S5_128K, "extract -mt1", None);
    let true_bytes = &want.last().expect("six members").2;
    for workers in [Some(1), None] {
        let mut sink = One("part5.txt", Vec::new());
        let source: Arc<dyn RangeSource> = Arc::new(archive.clone());
        let options = ReadOptions::default().with_workers(workers);
        extract(vec![source], &options, &mut sink, &mut ()).expect("reads whole");
        assert_eq!(sink.1.len(), 1, "{workers:?}");
        assert_eq!(sink.1[0].1, Some(true), "{workers:?}");
        assert!(&sink.1[0].2 == true_bytes, "{workers:?}");
    }
}
