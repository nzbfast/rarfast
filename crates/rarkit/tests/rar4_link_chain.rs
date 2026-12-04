//! A RAR 4 family LINK in a chain (spec F 3.3.12: a member under a Unix
//! host whose mode says symbolic link, its target its content) is a member
//! of its chain like any other: decoded against the head it continues,
//! and the head of what continues it (3.6.2 D1, 3.6.3 item 5); and its
//! faults are reported as a member's are (SPEC-API 4.2: every `open` the
//! sink answers `Write` or `Verify` is paired with a `close`, and what ends
//! the operation ends it, whatever the sink answered).
//!
//! The archives are this crate's own writer's, RAR 3.0, solid,
//! compressed, in the order added; the writer refuses to write a link (it
//! records no target), so the member that becomes one is written as a
//! plain file whose content is the target, and its header's mode is then
//! set to a link's and its CRC made again. Its target is a path the head
//! carries many times, so its packed bytes are matches into the head.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rarkit::{
    extract, Disposition, HostOs, MemberInfo, MemberOrder, MemberOutcome, MemberSpec, Payload,
    RangeSource, Rar4Version, ReadOptions, Result, Sink, WriteFormat, WriteMethod, WriteOptions,
    Writer,
};

const TARGET: &[u8] = b"deep/target/path/of/the/link/that/the/head/also/carries/many/times.txt";

fn head_text(seed: u32) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..3000u32 {
        out.extend_from_slice(format!("{:05} ", i.wrapping_mul(seed) % 99_991).as_bytes());
        out.extend_from_slice(TARGET);
        out.extend_from_slice(b" and more words\n");
    }
    out
}

/// A RAR 3.0 archive, solid and compressed, of `members` in order.
fn written(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = Writer::new(WriteOptions {
        format: WriteFormat::Rar4(Rar4Version::V30),
        method: WriteMethod::Compressed {
            level: 3,
            dictionary: Some(1 << 20),
        },
        solid: true,
        order: MemberOrder::AsAdded,
        filters: rarkit::FilterPolicy::Off,
        host_os: HostOs::Unix,
        ..WriteOptions::default()
    })
    .expect("options");
    for (name, data) in members {
        writer
            .add(MemberSpec {
                name: name.as_bytes(),
                payload: Payload::Bytes(data),
                mtime: None,
                attributes: 0o100644,
                host_os: HostOs::Unix,
                is_directory: false,
            })
            .expect("add");
    }
    let mut out = std::io::Cursor::new(Vec::new());
    writer.finish_seek(&mut out).expect("finish");
    out.into_inner()
}

/// One RAR 4 header: where it starts, its type, its flags, its size, and
/// where the next one starts.
struct Head {
    start: usize,
    kind: u8,
    size: usize,
    next: usize,
}

fn u16_at(a: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([a[at], a[at + 1]])
}

fn u32_at(a: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(a[at..at + 4].try_into().unwrap())
}

fn heads(a: &[u8]) -> Vec<Head> {
    assert_eq!(&a[..7], b"Rar!\x1a\x07\x00");
    let mut out = Vec::new();
    let mut at = 7;
    while at + 7 <= a.len() {
        let kind = a[at + 2];
        let flags = u16_at(a, at + 3);
        let size = usize::from(u16_at(a, at + 5));
        let add = if kind == 0x74 || flags & 0x8000 != 0 {
            u32_at(a, at + 7) as usize
        } else {
            0
        };
        out.push(Head {
            start: at,
            kind,
            size,
            next: at + size + add,
        });
        if kind == 0x7b {
            break;
        }
        at += size + add;
    }
    out
}

fn recrc(a: &mut [u8], head: &Head) {
    let crc = rarkit::checksum::crc32(&a[head.start + 2..head.start + head.size]) & 0xffff;
    a[head.start..head.start + 2].copy_from_slice(&(crc as u16).to_le_bytes());
}

fn name_of<'a>(a: &'a [u8], head: &Head) -> &'a [u8] {
    let len = usize::from(u16_at(a, head.start + 26));
    let large = u16_at(a, head.start + 3) & 0x100 != 0;
    let at = head.start + 32 + if large { 8 } else { 0 };
    &a[at..at + len]
}

/// The archive with the member `link` made a link (mode 0o120777), and
/// the main header's solid flag cleared where `clear` says so.
fn linked(mut a: Vec<u8>, link: &[u8], clear: bool) -> Vec<u8> {
    let hs = heads(&a);
    for h in &hs {
        if h.kind == 0x73 && clear {
            let flags = u16_at(&a, h.start + 3) & !0x0008;
            a[h.start + 3..h.start + 5].copy_from_slice(&flags.to_le_bytes());
            recrc(&mut a, h);
        }
        if h.kind == 0x74 && name_of(&a, h) == link {
            assert_eq!(a[h.start + 15], 3, "a Unix host");
            a[h.start + 28..h.start + 32].copy_from_slice(&0o120_777u32.to_le_bytes());
            recrc(&mut a, h);
        }
    }
    a
}

/// A member's verdict and the bytes written to it.
type Closed = (Option<bool>, usize);

/// What a read saw: each member's name, the target its `open` was given,
/// how it closed (`None` where never closed), and the operation's end.
#[derive(Debug, Default)]
struct Seen {
    members: Vec<(String, Option<Vec<u8>>, Option<Closed>)>,
    opens: usize,
    closes: usize,
}

struct Watch {
    want: Option<&'static str>,
    link_says: Disposition<()>,
    seen: Arc<Mutex<Seen>>,
}

impl Sink for Watch {
    type Out = Vec<u8>;
    fn open(&mut self, m: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        let name = String::from_utf8_lossy(m.name).into_owned();
        let mut seen = self.seen.lock().unwrap();
        seen.members.push((
            name.clone(),
            m.redirection.and_then(|r| r.target.map(<[u8]>::to_vec)),
            None,
        ));
        if self.want.is_some_and(|w| w != name) {
            return Ok(Disposition::Skip);
        }
        let disposition = if m.redirection.is_some() {
            match self.link_says {
                Disposition::Write(()) => Disposition::Write(Vec::new()),
                Disposition::Verify => Disposition::Verify,
                Disposition::Skip => Disposition::Skip,
            }
        } else {
            Disposition::Write(Vec::new())
        };
        if !matches!(disposition, Disposition::Skip) {
            seen.opens += 1;
        }
        Ok(disposition)
    }
    fn close(&mut self, m: &MemberInfo<'_>, o: Option<Vec<u8>>, v: &MemberOutcome) -> Result<()> {
        let name = String::from_utf8_lossy(m.name).into_owned();
        let mut seen = self.seen.lock().unwrap();
        seen.closes += 1;
        if let Some(entry) = seen.members.iter_mut().rev().find(|e| e.0 == name) {
            entry.2 = Some((v.checksum_ok, o.map_or(0, |o| o.len())));
        }
        Ok(())
    }
}

/// A source that fails every read STARTING inside `(from, to)` (the
/// link's packed bytes), counting them: a read of a header before them,
/// whatever it reaches, is served.
struct FailsFrom(Vec<u8>, u64, AtomicU64, u64);

impl RangeSource for FailsFrom {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if offset > self.1 && offset < self.3 {
            self.2.fetch_add(1, Ordering::SeqCst);
            FAILED.fetch_add(1, Ordering::SeqCst);
            return Err(std::io::Error::other("this test's source fails here"));
        }
        let at = (offset as usize).min(self.0.len());
        let n = buf.len().min(self.0.len() - at);
        buf[..n].copy_from_slice(&self.0[at..at + n]);
        Ok(n)
    }
    fn available(&self) -> u64 {
        self.0.len() as u64
    }
    fn len(&self) -> Option<u64> {
        Some(self.0.len() as u64)
    }
}

fn read(
    a: &[u8],
    want: Option<&'static str>,
    link_says: Disposition<()>,
    fails_in: Option<(u64, u64)>,
    width: Option<usize>,
) -> (Seen, std::result::Result<(), String>) {
    let source: Arc<dyn RangeSource> = match fails_in {
        Some((from, to)) => Arc::new(FailsFrom(a.to_vec(), from, AtomicU64::new(0), to)),
        None => Arc::new(a.to_vec()),
    };
    let seen = Arc::new(Mutex::new(Seen::default()));
    let mut sink = Watch {
        want,
        link_says,
        seen: Arc::clone(&seen),
    };
    let ended = extract(
        vec![source],
        &ReadOptions::default().with_workers(width),
        &mut sink,
        &mut (),
    );
    drop(sink);
    let seen = Arc::try_unwrap(seen).ok().unwrap().into_inner().unwrap();
    (
        seen,
        ended.map(|_| ()).map_err(|e| format!("{:?}", e.kind())),
    )
}

static FAILED: AtomicU64 = AtomicU64::new(0);

const WIDTHS: [Option<usize>; 2] = [Some(1), None];

/// The genuine order, flag set and flag cleared, every member wanted: the
/// control. The link opens with its target and closes good.
#[test]
fn a_link_in_its_chain_is_the_control() {
    let a = head_text(7);
    let base = written(&[("a.txt", &a), ("l", TARGET), ("b.txt", &a)]);
    for clear in [false, true] {
        let arm = linked(base.clone(), b"l", clear);
        for width in WIDTHS {
            let (seen, ended) = read(&arm, None, Disposition::Verify, None, width);
            assert!(ended.is_ok(), "clear {clear} width {width:?}: {ended:?}");
            let l = seen.members.iter().find(|m| m.0 == "l").expect("the link");
            assert_eq!(l.1.as_deref(), Some(TARGET), "clear {clear}");
            assert_eq!(l.2, Some((Some(true), 0)), "clear {clear}");
        }
    }
}

/// AG sweep 2.4c, the first half: under a cleared flag, a link that
/// continues a chain whose head the sink skipped has that head decoded
/// first (3.6.3 item 5), as any member continuing one does: its target is
/// its own, and so are the bytes of the member continuing IT.
#[test]
fn a_link_continuing_a_skipped_head_replays_it() {
    let a = head_text(7);
    let arm = linked(
        written(&[("a.txt", &a), ("l", TARGET), ("b.txt", &a)]),
        b"l",
        true,
    );
    let mut wrong = Vec::new();
    for want in ["l", "b.txt"] {
        for width in WIDTHS {
            let (seen, ended) = read(&arm, Some(want), Disposition::Verify, None, width);
            let at = format!("want {want} width {width:?}");
            if ended.is_err() {
                wrong.push(format!("{at}: {ended:?}"));
            }
            for (name, target, closed) in &seen.members {
                if name == "l" && target.as_deref() != Some(TARGET) {
                    wrong.push(format!("{at}: the link's target {target:?}"));
                }
                if name == want && closed.is_none_or(|c| c.0 != Some(true)) {
                    wrong.push(format!("{at}: {name} closed {closed:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// AG sweep 2.4c, the second half: a link that HEADS a chain (its bit
/// clear) under a cleared flag, after a head the sink skipped. The member
/// continuing the link is decoded on the link's window, never on the
/// skipped head's replayed in its place.
#[test]
fn a_link_heading_a_chain_is_its_head() {
    let a = head_text(7);
    let first = written(&[("a.txt", &a)]);
    let second = written(&[("l", TARGET), ("b.txt", &head_text(7))]);
    // `a.txt`'s file header and data, then the second archive's link and
    // the member continuing it, under the second's main header.
    let fh = heads(&first);
    let sh = heads(&second);
    let a_file = fh.iter().find(|h| h.kind == 0x74).expect("a.txt");
    let l_file = sh.iter().find(|h| h.kind == 0x74).expect("l");
    let mut spliced = second[..l_file.start].to_vec();
    spliced.extend_from_slice(&first[a_file.start..a_file.next]);
    spliced.extend_from_slice(&second[l_file.start..]);
    let arm = linked(spliced, b"l", true);
    let mut wrong = Vec::new();
    for width in WIDTHS {
        let (seen, ended) = read(&arm, Some("b.txt"), Disposition::Verify, None, width);
        let at = format!("width {width:?}");
        if ended.is_err() {
            wrong.push(format!("{at}: {ended:?}"));
        }
        let b = seen.members.iter().find(|m| m.0 == "b.txt");
        if b.is_none_or(|b| b.2 != Some((Some(true), a.len()))) {
            wrong.push(format!("{at}: b.txt {:?}", b.map(|b| &b.2)));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// AG sweep 2.6: the source fails inside the link's packed bytes. That
/// ends the operation (`Source`) whatever the sink answers the link,
/// `Write`, `Verify` or `Skip`, and an `open` answered `Write` or
/// `Verify` is never left without its `close`.
#[test]
fn a_source_failing_inside_a_link_ends_the_operation_and_pairs_its_open() {
    // A target too long to come in with its header's read, and no
    // repeat of anything before it.
    let mut x = 0x2545_f491u32;
    let long: Vec<u8> = (0..60_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            b'a' + (x % 26) as u8
        })
        .collect();
    let a = head_text(7);
    let arm = linked(
        written(&[("a.txt", &a), ("l", &long), ("b.txt", &a)]),
        b"l",
        false,
    );
    let l = heads(&arm)
        .into_iter()
        .find(|h| h.kind == 0x74 && name_of(&arm, h) == b"l")
        .expect("the link");
    let inside = ((l.start + l.size) as u64, l.next as u64);
    let mut wrong = Vec::new();
    for says in [
        Disposition::Write(()),
        Disposition::Verify,
        Disposition::Skip,
    ] {
        for width in WIDTHS {
            let at = format!("{:?} width {width:?}", std::mem::discriminant(&says));
            let (seen, ended) = read(&arm, None, clone(&says), Some(inside), width);
            if !ended.as_ref().is_err_and(|e| e.starts_with("Source")) {
                wrong.push(format!("{at}: ended {ended:?}"));
            }
            let failed = FAILED.swap(0, Ordering::SeqCst);
            if failed == 0 {
                wrong.push(format!("{at}: no read inside the link failed"));
            }
            if seen.opens != seen.closes {
                wrong.push(format!(
                    "{at}: {} opens, {} closes",
                    seen.opens, seen.closes
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

fn clone(d: &Disposition<()>) -> Disposition<()> {
    match d {
        Disposition::Write(()) => Disposition::Write(()),
        Disposition::Verify => Disposition::Verify,
        Disposition::Skip => Disposition::Skip,
    }
}
