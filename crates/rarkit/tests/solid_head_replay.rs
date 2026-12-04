//! The head of a chain that the walk skipped, replayed for the member
//! that continues it, in an archive whose main flag says it is not solid
//! (spec F 3.6.2 D1 and D8; 3.6.3 items 2 and 5; 3.7.3).
//!
//! The member bit alone decides which members continue (D1), so a RAR 5
//! archive with its main solid flag cleared and its member bits as
//! written still holds a chain. The reader dispatches and skips such an
//! archive's members as independent ones, notes the head of each chain
//! it did not decode, and decodes that head to no output when a later
//! member turns out to continue it. Two faults were found in that replay
//! on 11 Nov 2026, and each is pinned here:
//!
//! - an ENCRYPTED head was not noted at all, so the member continuing it
//!   was decoded against a fresh window: 200,000 wrong bytes here, and
//!   `Ok` with no failure counted when the member carries no CRC32;
//! - the head was replayed from bytes the walk had already RELEASED
//!   (`Progress::released`, spec F 3.7.3), and the source error a
//!   source that drops released bytes gives was dropped with the replay's
//!   own result: wrong bytes again, under an overall `Ok`.
//!
//! **The archives** beside this file are GENUINE: rar 7.23 for macOS
//! (arm64), made by `make.sh` there, all `All OK` under `unrar t` 7.23
//! with and without the edits below. `a.txt` and `b.txt` are the same
//! 200,000 bytes of text, so `b.txt` is packed as matches into `a.txt`;
//! `s.bin` is a stored member. Each arm clears the main solid flag of
//! every volume and re-makes that header's checksum; the `unchecked`
//! arms also take the optional CRC32 field out of `b.txt`'s header. The
//! reference answered `All OK` for every edited arm (`unrar t -pSecret`,
//! 11 Nov 2026).
//!
//! **Where this reader and the reference differ.** Asked for `b.txt`
//! ALONE from an edited arm (`unrar x -pSecret <arm> b.txt`, both streams
//! read), unrar 7.23 does not decode the skipped head: with the CRC32 it
//! reports `b.txt - checksum error`, exit 3; without it, it writes
//! 200,000 other bytes (sha256 `9554ef9e...`) and says `All OK`, exit 0.
//! Spec F 3.6.3 items 1 and 5 decide the chain by the member bit and have
//! a skipped head decoded whenever a later member of its chain is wanted,
//! whatever the archive flag (D1); this reader follows the specification
//! and delivers the true bytes. The difference is reported, not matched.
//!
//! **A head split across volumes** cannot be read again from one
//! volume's range. The member continuing it is refused,
//! `Corrupt(Stream)`, and so is the rest of its chain, as for a chain
//! whose head is missing (3.6.3 item 8); until 11 Nov 2026 it was decoded
//! against a fresh window and, with no CRC32, delivered as `Ok`. Reading
//! such a head again across volumes is owed.
//!
//! Every read asks for `b.txt` alone, through a source that refuses a
//! read below what the walk has released and counts each such read, at
//! one worker and at the default width.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rarkit::{
    extract, Disposition, ErrorKind, ExtractReport, MemberInfo, MemberOutcome, ParallelSink,
    Password, Progress, RangeSource, ReadOptions, Result, Sink,
};

macro_rules! archive {
    ($name:literal) => {
        include_bytes!(concat!("solid_head_replay/", $name)) as &[u8]
    };
}

const PLAIN: &[&[u8]] = &[archive!("plain.rar")];
const ENC: &[&[u8]] = &[archive!("enc.rar")];
const VOL: &[&[u8]] = &[archive!("vol.part01.rar"), archive!("vol.part02.rar")];
const VENC: &[&[u8]] = &[archive!("venc.part01.rar"), archive!("venc.part02.rar")];
const CROSS: &[&[u8]] = &[archive!("cross.part01.rar"), archive!("cross.part02.rar")];
const CROSSENC: &[&[u8]] = &[
    archive!("crossenc.part01.rar"),
    archive!("crossenc.part02.rar"),
];
const VSPLIT: &[&[u8]] = &[archive!("vsplit.part01.rar"), archive!("vsplit.part02.rar")];
const VSPLITENC: &[&[u8]] = &[
    archive!("vsplitenc.part01.rar"),
    archive!("vsplitenc.part02.rar"),
];

const PASSWORD: &str = "Secret";
/// One member, `e.txt`, encrypted under "Other": the head of a second
/// chain, spliced between `plain.rar`'s two members.
const HEAD2: &[u8] = archive!("head2.rar");

// ---- spec F 3.2's layout: enough of it to rewrite two fields ----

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

/// One RAR 5 header: where it starts, where its size field ends, where
/// its checksummed span ends, its type, and where its type specific
/// fields begin.
struct Head {
    start: usize,
    body: usize,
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
            body,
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

fn recrc(a: &mut [u8], start: usize, end: usize) {
    let crc = crc32fast::hash(&a[start + 4..end]);
    a[start..start + 4].copy_from_slice(&crc.to_le_bytes());
}

/// The volume with the main archive flag 0x0004 cleared.
fn flag_clear(genuine: &[u8]) -> Vec<u8> {
    let mut a = genuine.to_vec();
    let main = heads(genuine)
        .into_iter()
        .find(|h| h.kind == 1)
        .expect("a main header");
    assert!(a[main.fields] < 0x80, "one byte of flags");
    assert_eq!(a[main.fields] & 0x04, 0x04, "solid as written");
    a[main.fields] &= !0x04;
    recrc(&mut a, main.start, main.end);
    a
}

/// The volume with the optional CRC32 field of `name`'s header taken out
/// (file flag 0x0004, spec F 3.2.6), the header's size and checksum
/// re-made. Volumes that do not hold `name` come back as they were.
fn unchecked(volume: &[u8], name: &str) -> Vec<u8> {
    for head in heads(volume) {
        if head.kind != 2 {
            continue;
        }
        let (flags, k) = vint(volume, head.fields);
        let k = vint(volume, k).1; // unpacked size
        let mut crc = vint(volume, k).1; // attributes
        if flags & 2 != 0 {
            crc += 4;
        }
        let mut ci = crc;
        if flags & 4 != 0 {
            ci += 4;
        }
        let k = vint(volume, ci).1; // compression information
        let k = vint(volume, k).1; // host OS
        let (len, k) = vint(volume, k);
        if &volume[k..k + len as usize] != name.as_bytes() {
            continue;
        }
        assert_eq!(flags & 4, 4, "{name} carries a CRC32");
        assert!(volume[head.fields] < 0x80, "one byte of file flags");
        let (size, _) = vint(volume, head.start + 4);
        assert_eq!(head.body, head.start + 5, "a one byte size");
        assert!((4..0x80).contains(&size));
        let mut a = Vec::with_capacity(volume.len());
        a.extend_from_slice(&volume[..crc]);
        a.extend_from_slice(&volume[crc + 4..]);
        a[head.fields] &= !4;
        a[head.start + 4] = (size - 4) as u8;
        recrc(&mut a, head.start, head.end - 4);
        return a;
    }
    volume.to_vec()
}

fn edited(set: &[&[u8]], drop_crc: bool) -> Vec<Vec<u8>> {
    set.iter()
        .map(|v| {
            let v = flag_clear(v);
            if drop_crc {
                unchecked(&v, "b.txt")
            } else {
                v
            }
        })
        .collect()
}

// ---- a source that drops what is released ----

/// A volume whose bytes below `floor` are gone: a read there fails and
/// is counted.
struct Dropping {
    bytes: Vec<u8>,
    floor: AtomicU64,
    late: Arc<AtomicU64>,
}

impl RangeSource for Dropping {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if offset < self.floor.load(Ordering::SeqCst) {
            self.late.fetch_add(1, Ordering::SeqCst);
            return Err(std::io::Error::other(format!(
                "offset {offset} was released"
            )));
        }
        let at = (offset as usize).min(self.bytes.len());
        let n = buf.len().min(self.bytes.len() - at);
        buf[..n].copy_from_slice(&self.bytes[at..at + n]);
        Ok(n)
    }

    fn available(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn len(&self) -> Option<u64> {
        Some(self.bytes.len() as u64)
    }
}

/// Drops each volume's bytes as the walk releases them.
struct Dropper(Vec<Arc<Dropping>>);

impl Progress for Dropper {
    fn released(&mut self, volume: u32, offset: u64) -> Result<()> {
        let floor = &self.0[volume as usize].floor;
        floor.fetch_max(offset, Ordering::SeqCst);
        Ok(())
    }

    fn volume_done(&mut self, volume: u32) -> Result<()> {
        let v = &self.0[volume as usize];
        v.floor.fetch_max(v.bytes.len() as u64, Ordering::SeqCst);
        Ok(())
    }
}

// ---- the reads ----

/// Wants `b.txt` alone; keeps its bytes and its verdict, and cancels the
/// operation as it opens it when asked to.
struct One {
    got: Vec<(Option<bool>, Vec<u8>)>,
    cancel_at_open: Option<Arc<AtomicBool>>,
}

impl Sink for One {
    type Out = Vec<u8>;

    fn open(&mut self, member: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        if member.name != b"b.txt" {
            return Ok(Disposition::Skip);
        }
        if let Some(flag) = &self.cancel_at_open {
            flag.store(true, Ordering::SeqCst);
        }
        Ok(Disposition::Write(Vec::new()))
    }

    fn close(
        &mut self,
        member: &MemberInfo<'_>,
        out: Option<Vec<u8>>,
        outcome: &MemberOutcome,
    ) -> Result<()> {
        if member.name == b"b.txt" {
            self.got
                .push((outcome.checksum_ok, out.unwrap_or_default()));
        }
        Ok(())
    }
}

struct Read {
    got: Vec<(Option<bool>, Vec<u8>)>,
    ended: Result<ExtractReport>,
    late: u64,
}

fn read(set: &[Vec<u8>], workers: Option<usize>, cancel: bool) -> Read {
    let late = Arc::new(AtomicU64::new(0));
    let volumes: Vec<Arc<Dropping>> = set
        .iter()
        .map(|v| {
            Arc::new(Dropping {
                bytes: v.clone(),
                floor: AtomicU64::new(0),
                late: Arc::clone(&late),
            })
        })
        .collect();
    let sources: Vec<Arc<dyn RangeSource>> = volumes
        .iter()
        .map(|v| Arc::clone(v) as Arc<dyn RangeSource>)
        .collect();
    let flag = cancel.then(|| Arc::new(AtomicBool::new(false)));
    let options = ReadOptions::default()
        .with_workers(workers)
        .with_password(Some(Password::from(PASSWORD)))
        .with_cancel(flag.clone());
    let mut sink = One {
        got: Vec::new(),
        cancel_at_open: flag,
    };
    let ended = extract(sources, &options, &mut sink, &mut Dropper(volumes));
    Read {
        got: sink.got,
        ended,
        late: late.load(Ordering::SeqCst),
    }
}

/// The true bytes of `b.txt`: the genuine set read whole, its checksum
/// verified.
fn truth(set: &[&[u8]]) -> Vec<u8> {
    let genuine: Vec<Vec<u8>> = set.iter().map(|v| v.to_vec()).collect();
    let r = read(&genuine, Some(1), false);
    r.ended.expect("the genuine set reads");
    assert_eq!(r.got.len(), 1);
    assert_eq!(r.got[0].0, Some(true));
    assert_eq!(r.got[0].1.len(), 200_000);
    r.got.into_iter().next().unwrap().1
}

const WIDTHS: [Option<usize>; 2] = [Some(1), None];

/// `b.txt` alone, from the set with its flag cleared, with and without
/// its CRC32, at both widths: its true bytes, its own verdict, `Ok`, and
/// not one read below a release.
fn selected_alone_is_true(what: &str, set: &[&[u8]]) {
    let want = truth(set);
    for drop_crc in [false, true] {
        let arm = edited(set, drop_crc);
        for workers in WIDTHS {
            let at = format!("{what}, crc dropped {drop_crc}, workers {workers:?}");
            let r = read(&arm, workers, false);
            assert_eq!(r.late, 0, "{at}: read below a release");
            let report = r.ended.unwrap_or_else(|e| panic!("{at}: {e:?}"));
            assert_eq!(report.checksum_failures, 0, "{at}");
            assert_eq!(r.got.len(), 1, "{at}");
            let (ok, bytes) = &r.got[0];
            assert_eq!(*ok, (!drop_crc).then_some(true), "{at}");
            assert!(*bytes == want, "{at}: b.txt's bytes");
        }
    }
}

/// Bug A's shape: the head encrypted, one volume.
#[test]
fn an_encrypted_skipped_head_is_replayed() {
    selected_alone_is_true("enc", ENC);
}

/// Bug B's shape: the head plain, one volume, its bytes released before
/// the member continuing it is reached.
#[test]
fn a_skipped_head_is_not_read_after_its_release() {
    selected_alone_is_true("plain", PLAIN);
}

/// The head whole in the first volume and the member continuing it in
/// the second, a stored member split across the two between them (3.6.3
/// item 3: the chain passes over it).
#[test]
fn a_head_replayed_across_a_stored_member_split_over_volumes() {
    selected_alone_is_true("vol", VOL);
    selected_alone_is_true("venc", VENC);
}

/// The head ends the first volume and the member continuing it begins
/// the second: the walk crosses between the two members.
#[test]
fn a_head_replayed_across_a_volume_boundary() {
    selected_alone_is_true("cross", CROSS);
    selected_alone_is_true("crossenc", CROSSENC);
}

/// A head split across volumes, plain and encrypted: it cannot be read
/// again from one volume's range, so the member continuing it is refused
/// `Corrupt(Stream)` with no byte delivered. Until 11 Nov 2026 it was
/// decoded against a fresh window, and without a CRC32 came out `Ok`
/// with other bytes. The reference decodes it (`unrar t`, All OK);
/// reading such a head again across volumes is owed.
#[test]
fn a_head_split_across_volumes() {
    for (what, set) in [("vsplit", VSPLIT), ("vsplitenc", VSPLITENC)] {
        let want = truth(set);
        for drop_crc in [false, true] {
            let arm = edited(set, drop_crc);
            for workers in WIDTHS {
                let at = format!("{what}, crc dropped {drop_crc}, workers {workers:?}");
                let r = read(&arm, workers, false);
                assert_eq!(r.late, 0, "{at}: read below a release");
                // Refused: closed failed, no byte delivered, and the
                // operation reports the refusal by its kind.
                assert_eq!(r.got.len(), 1, "{at}");
                assert_eq!(r.got[0].0, Some(false), "{at}");
                assert!(r.got[0].1.is_empty(), "{at}: bytes delivered");
                match &r.ended {
                    Err(e) => assert!(
                        matches!(e.kind(), ErrorKind::Corrupt(rarkit::Corruption::Stream)),
                        "{at}: {e:?}"
                    ),
                    Ok(report) => panic!("{at}: Ok, {} failures", report.checksum_failures),
                }
                let _ = &want;
            }
        }
    }
}

/// Cancelled as the continuing member is opened, before its head is
/// replayed: the operation ends `Cancelled`, no member is closed failed
/// for it, and none is delivered with bytes that are not its own.
#[test]
fn cancelled_during_the_replay() {
    for (what, set) in [("plain", PLAIN), ("enc", ENC), ("cross", CROSS)] {
        let want = truth(set);
        for drop_crc in [false, true] {
            let arm = edited(set, drop_crc);
            for workers in WIDTHS {
                let at = format!("{what}, crc dropped {drop_crc}, workers {workers:?}");
                let r = read(&arm, workers, true);
                assert_eq!(r.late, 0, "{at}: read below a release");
                match &r.ended {
                    Err(e) => assert!(matches!(e.kind(), ErrorKind::Cancelled), "{at}: {e:?}"),
                    Ok(_) => panic!("{at}: not cancelled"),
                }
                // Where the head was read ahead of the volume's end, the
                // member is decoded whole before the cancel is polled, and
                // is then its own true bytes.
                for (ok, bytes) in &r.got {
                    if *ok == Some(true) || bytes.len() == want.len() {
                        assert!(*bytes == want, "{at}: other bytes");
                    }
                }
                assert!(
                    r.got.iter().all(|(ok, _)| *ok != Some(false)),
                    "{at}: a member failed for the cancel: {:?}",
                    r.got.iter().map(|g| g.0).collect::<Vec<_>>()
                );
            }
        }
    }
}

/// A cross-check on outside inputs, where `RARKIT_SOLID_HEAD_INPUTS`
/// names a directory holding them: `encrypted.rar` (two identical members
/// of 730,000 bytes, solid, password `Secret`) and the same archive with
/// its main solid flag cleared, `encrypted-flagclear.rar`, and with the
/// CRC32 of `part5.txt` also taken out, `encrypted-flagclear-unchecked.rar`.
/// `part5.txt` alone must come out of the edited two as it does from the
/// original. Not a dependency: without the variable this checks nothing.
#[test]
fn outside_archives_where_named() {
    let Some(dir) = std::env::var_os("RARKIT_SOLID_HEAD_INPUTS") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let original = std::fs::read(dir.join("encrypted.rar")).expect("encrypted.rar");
    struct Part5(Vec<(Option<bool>, Vec<u8>)>);
    impl Sink for Part5 {
        type Out = Vec<u8>;
        fn open(&mut self, m: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
            Ok(if m.name == b"part5.txt" {
                Disposition::Write(Vec::new())
            } else {
                Disposition::Skip
            })
        }
        fn close(
            &mut self,
            m: &MemberInfo<'_>,
            o: Option<Vec<u8>>,
            v: &MemberOutcome,
        ) -> Result<()> {
            if m.name == b"part5.txt" {
                self.0.push((v.checksum_ok, o.unwrap_or_default()));
            }
            Ok(())
        }
    }
    let one = |bytes: &[u8], workers: Option<usize>| {
        let source: Arc<dyn RangeSource> = Arc::new(bytes.to_vec());
        let options = ReadOptions::default()
            .with_workers(workers)
            .with_password(Some(Password::from(PASSWORD)));
        let mut sink = Part5(Vec::new());
        let ended = extract(vec![source], &options, &mut sink, &mut ());
        (ended, sink.0)
    };
    let (ended, want) = one(&original, Some(1));
    ended.expect("the original reads");
    assert_eq!(want.len(), 1);
    assert_eq!(want[0].0, Some(true));
    let want = &want[0].1;
    for name in [
        "encrypted-flagclear.rar",
        "encrypted-flagclear-unchecked.rar",
    ] {
        let bytes = std::fs::read(dir.join(name)).expect("beside encrypted.rar");
        for workers in WIDTHS {
            let (ended, got) = one(&bytes, workers);
            let report = ended.unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(report.checksum_failures, 0, "{name} {workers:?}");
            assert_eq!(got.len(), 1, "{name}");
            assert!(got[0].1 == *want, "{name} {workers:?}: part5.txt's bytes");
        }
    }
}

/// Every route reads every member of every edited set whole and true:
/// the control, which held before the fix too.
#[test]
fn every_member_wanted_is_the_control() {
    struct All(Mutex<Vec<(String, Option<bool>, usize)>>);
    impl Sink for All {
        type Out = Vec<u8>;
        fn open(&mut self, _: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
            Ok(Disposition::Write(Vec::new()))
        }
        fn close(
            &mut self,
            m: &MemberInfo<'_>,
            o: Option<Vec<u8>>,
            v: &MemberOutcome,
        ) -> Result<()> {
            self.0.lock().unwrap().push((
                String::from_utf8_lossy(m.name).into_owned(),
                v.checksum_ok,
                o.map_or(0, |o| o.len()),
            ));
            Ok(())
        }
    }
    for set in [PLAIN, ENC, VOL, VENC, CROSS, CROSSENC, VSPLIT, VSPLITENC] {
        let arm = edited(set, false);
        for workers in WIDTHS {
            let sources: Vec<Arc<dyn RangeSource>> = arm
                .iter()
                .map(|v| Arc::new(v.clone()) as Arc<dyn RangeSource>)
                .collect();
            let options = ReadOptions::default()
                .with_workers(workers)
                .with_password(Some(Password::from(PASSWORD)));
            let mut sink = All(Mutex::new(Vec::new()));
            let report = extract(sources, &options, &mut sink, &mut ()).expect("reads");
            assert_eq!(report.checksum_failures, 0);
            let got = sink.0.into_inner().unwrap();
            assert!(got.iter().all(|(_, ok, _)| *ok == Some(true)), "{got:?}");
        }
    }
}

/// Writes every edited arm under `target/solid-head-replay-arms`, for the
/// reference to test (`unrar t -pSecret`). Not a check of its own.
#[test]
#[ignore]
fn write_the_edited_arms() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("solid-head-replay-arms");
    std::fs::create_dir_all(&dir).unwrap();
    let sets = [
        ("plain", PLAIN),
        ("enc", ENC),
        ("vol", VOL),
        ("venc", VENC),
        ("cross", CROSS),
        ("crossenc", CROSSENC),
        ("vsplit", VSPLIT),
        ("vsplitenc", VSPLITENC),
    ];
    for (name, set) in sets {
        for drop_crc in [false, true] {
            let arm = edited(set, drop_crc);
            let tag = if drop_crc { "unchecked" } else { "flagclear" };
            for (n, v) in arm.iter().enumerate() {
                let file = if arm.len() == 1 {
                    format!("{name}-{tag}.rar")
                } else {
                    format!("{name}-{tag}.part{:02}.rar", n + 1)
                };
                std::fs::write(dir.join(file), v).unwrap();
            }
        }
    }
    eprintln!("{}", dir.display());
}

/// A closed member: its name, its verdict and its bytes.
type Closed = (String, Option<bool>, Vec<u8>);

/// THE POOL (`extract_parallel`) on the same sets, flag cleared: every
/// member wanted and `b.txt` alone, at one worker and at four. A head the
/// pool hands to a worker, or skips, is still the dictionary its chained
/// successor decodes against (SPEC-F 3.6.2 D1, 3.6.3 item 5): every member
/// it closes is closed good, `b.txt` with its true bytes.
///
/// A head SPLIT across volumes (`vsplit`) is a split job of a worker's in
/// the pool, and cannot be read again from one volume's range: `b.txt` is
/// refused `Corrupt(Stream)` with no byte, wanted alone or with every
/// member, as the walk refuses it when it was skipped
/// ([`a_head_split_across_volumes`]). Reading such a head again across
/// volumes is owed. So is the head a worker decoded being decoded again on
/// the walk for `b.txt`, a second read of its range that SPEC-API 5.4 does
/// not list.
#[test]
fn the_pool_decodes_a_chain_under_a_clear_flag() {
    struct Pooled {
        only_b: bool,
        got: Mutex<Vec<Closed>>,
    }
    impl ParallelSink for Pooled {
        type Out = Vec<u8>;
        fn open(&self, m: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
            Ok(if self.only_b && m.name != b"b.txt" {
                Disposition::Skip
            } else {
                Disposition::Write(Vec::new())
            })
        }
        fn close(&self, m: &MemberInfo<'_>, o: Option<Vec<u8>>, v: &MemberOutcome) -> Result<()> {
            self.got.lock().unwrap().push((
                String::from_utf8_lossy(m.name).into_owned(),
                v.checksum_ok,
                o.unwrap_or_default(),
            ));
            Ok(())
        }
    }
    let mut wrong = Vec::new();
    for (what, set) in [
        ("plain", PLAIN),
        ("enc", ENC),
        ("vol", VOL),
        ("venc", VENC),
        ("cross", CROSS),
        ("crossenc", CROSSENC),
        ("vsplit", VSPLIT),
        ("vsplitenc", VSPLITENC),
    ] {
        let want = truth(set);
        let arm = edited(set, false);
        let split_head = what.starts_with("vsplit");
        for only_b in [false, true] {
            for width in [1usize, 4] {
                let at = format!("{what} only b {only_b} width {width}");
                let sources: Vec<Arc<dyn RangeSource>> = arm
                    .iter()
                    .map(|v| Arc::new(v.clone()) as Arc<dyn RangeSource>)
                    .collect();
                let options = ReadOptions::default()
                    .with_workers(Some(width))
                    .with_password(Some(Password::from(PASSWORD)));
                let sink = Pooled {
                    only_b,
                    got: Mutex::new(Vec::new()),
                };
                let ended = rarkit::extract_parallel(sources, &options, &sink, width);
                let got = sink.got.into_inner().unwrap();
                let refused_b = matches!(
                    &ended,
                    Err(e) if matches!(e.kind(), ErrorKind::Corrupt(rarkit::Corruption::Stream))
                );
                match &ended {
                    Err(_) if split_head && refused_b => {}
                    Err(e) => wrong.push(format!("{at}: {:?}", e.kind())),
                    Ok(_) if split_head => wrong.push(format!("{at}: Ok over a split head")),
                    Ok(_) => {}
                }
                for (name, ok, bytes) in &got {
                    if split_head && name == "b.txt" {
                        if *ok != Some(false) || !bytes.is_empty() {
                            wrong.push(format!("{at}: b.txt {ok:?} with {} bytes", bytes.len()));
                        }
                        continue;
                    }
                    if *ok != Some(true) {
                        wrong.push(format!("{at}: {name} closed {ok:?}"));
                    }
                    if name == "b.txt" && *bytes != want {
                        wrong.push(format!("{at}: b.txt's bytes"));
                    }
                }
                if !got.iter().any(|(n, _, _)| n == "b.txt") {
                    wrong.push(format!("{at}: b.txt never closed"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// `plain.rar`, flag cleared, with `head2.rar`'s encrypted `e.txt`
/// spliced between `a.txt` and `b.txt`: `b.txt` continues the chain that
/// `e.txt` heads (its bit set, 3.6.2 D1), not `a.txt`'s.
fn spliced() -> Vec<u8> {
    let p = flag_clear(PLAIN[0]);
    let ph = heads(&p);
    let eh = heads(HEAD2);
    assert_eq!((ph[1].kind, ph[2].kind, eh[1].kind), (2, 2, 2));
    let mut out = p[..ph[2].start].to_vec();
    out.extend_from_slice(&HEAD2[eh[1].start..eh[2].start]);
    out.extend_from_slice(&p[ph[2].start..]);
    out
}

/// AG sweep 2.5: a chain's head REFUSED before it is decoded (its key
/// cannot be had: no password, or the wrong one) breaks its chain. The
/// member continuing it is never decoded against the chain BEFORE it,
/// whose window the decoders still hold, so `b.txt` is never closed good
/// and none of `a.txt`'s bytes come out under its name (SPEC-F 3.6.2,
/// 3.6.3 item 8). Every member wanted and `b.txt` alone, by the walk and
/// by the pool.
#[test]
fn a_refused_head_breaks_its_chain() {
    struct Pooled {
        only_b: bool,
        got: Mutex<Vec<(String, Option<bool>, usize)>>,
    }
    impl Pooled {
        fn open_one(&self, m: &MemberInfo<'_>) -> Disposition<Vec<u8>> {
            if self.only_b && m.name != b"b.txt" {
                Disposition::Skip
            } else {
                Disposition::Write(Vec::new())
            }
        }
        fn close_one(&self, m: &MemberInfo<'_>, o: Option<Vec<u8>>, v: &MemberOutcome) {
            self.got.lock().unwrap().push((
                String::from_utf8_lossy(m.name).into_owned(),
                v.checksum_ok,
                o.map_or(0, |o| o.len()),
            ));
        }
    }
    impl ParallelSink for Pooled {
        type Out = Vec<u8>;
        fn open(&self, m: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
            Ok(self.open_one(m))
        }
        fn close(&self, m: &MemberInfo<'_>, o: Option<Vec<u8>>, v: &MemberOutcome) -> Result<()> {
            self.close_one(m, o, v);
            Ok(())
        }
    }
    impl Sink for &Pooled {
        type Out = Vec<u8>;
        fn open(&mut self, m: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
            Ok(self.open_one(m))
        }
        fn close(
            &mut self,
            m: &MemberInfo<'_>,
            o: Option<Vec<u8>>,
            v: &MemberOutcome,
        ) -> Result<()> {
            self.close_one(m, o, v);
            Ok(())
        }
    }
    let arm = spliced();
    let mut wrong = Vec::new();
    for password in [None, Some("Wrong")] {
        for only_b in [false, true] {
            for (pool, width) in [
                (false, Some(1)),
                (false, None),
                (true, Some(1)),
                (true, Some(4)),
            ] {
                let at =
                    format!("password {password:?} only b {only_b} pool {pool} width {width:?}");
                let sources: Vec<Arc<dyn RangeSource>> =
                    vec![Arc::new(arm.clone()) as Arc<dyn RangeSource>];
                let options = ReadOptions::default()
                    .with_workers(width)
                    .with_password(password.map(Password::from));
                let sink = Pooled {
                    only_b,
                    got: Mutex::new(Vec::new()),
                };
                let _ = if pool {
                    rarkit::extract_parallel(sources, &options, &sink, width.unwrap_or(1))
                } else {
                    extract(sources, &options, &mut &sink, &mut ())
                };
                for (name, ok, len) in sink.got.into_inner().unwrap() {
                    if name == "b.txt" && (ok == Some(true) || len > 0) {
                        wrong.push(format!("{at}: b.txt closed {ok:?} with {len} bytes"));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
