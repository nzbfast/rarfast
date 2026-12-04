//! A chain's head under a cleared main flag (SPEC-F 3.6.2 D1) whose
//! stream runs far past its declared size: every symbol of its blocks is
//! applied to the window past the declared end (SPEC-H2 3.1), and the
//! member continuing it reaches back into that window as far as its
//! dictionary. The window it reaches into is the dictionary's, whatever
//! the head declared.
//!
//! The archive is this crate's own writer's, solid, an 8 MiB dictionary:
//! `a.txt` and `b.txt`, the same bytes, so `b.txt` is matches back into
//! `a.txt` as far as its start. Then the main header's solid flag is
//! cleared and `a.txt` is declared 2,000 bytes short of what its stream
//! writes, its CRC32 left as written: its output is its declared bytes
//! (and fails its checksum), and the 2,000 past them are surplus, in the
//! window, as SPEC-H2 3.1 measured surplus. The declared size is 100
//! bytes under 4 MiB, where a ring sized from it is closest to its end.
//!
//! AG sweep 3.4 asked whether the head's ring, sized from its declared
//! size under a cleared flag, loses its front to the surplus. Not here:
//! rarkit and the reference (`unrar x -kb`, rar 7.23) both give `b.txt`
//! its true bytes. Where the surplus is MiBs (a 6 MiB stream declared
//! 2,097,200 bytes), rarkit's walk loses it under a cleared flag and keeps
//! it under the flag as written, and the reference fails `b.txt` under
//! both: what a successor sees past a surplus that large is a question
//! the specification leaves open.

use std::sync::{Arc, Mutex};

use rarkit::{
    extract, Disposition, HostOs, MemberInfo, MemberOrder, MemberOutcome, MemberSpec, Payload,
    RangeSource, ReadOptions, Result, Sink, WriteMethod, WriteOptions, Writer,
};

const DECLARED: u64 = (4 << 20) - 100;
const TRUE: usize = DECLARED as usize + 2_000;

fn text() -> Vec<u8> {
    let mut out = Vec::with_capacity(TRUE + 64);
    let mut s = 11u64;
    while out.len() < TRUE {
        s = s.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        out.extend_from_slice(
            format!("{:08} a line of the long head {}\n", s >> 37, s % 997).as_bytes(),
        );
    }
    out.truncate(TRUE);
    out
}

fn written(a: &[u8]) -> Vec<u8> {
    let mut writer = Writer::new(WriteOptions {
        method: WriteMethod::Compressed {
            level: 3,
            dictionary: Some(8 << 20),
        },
        solid: true,
        order: MemberOrder::AsAdded,
        host_os: HostOs::Unix,
        ..WriteOptions::default()
    })
    .expect("options");
    for name in ["a.txt", "b.txt"] {
        writer
            .add(MemberSpec {
                name: name.as_bytes(),
                payload: Payload::Bytes(a),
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

/// Each header: its start, the end of its checksummed span, its type and
/// where its type specific fields begin.
fn heads(a: &[u8]) -> Vec<(usize, usize, u64, usize)> {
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
        out.push((at, end, kind, k));
        if kind == 5 {
            break;
        }
        at = end + data as usize;
    }
    out
}

fn recrc(a: &mut [u8], start: usize, end: usize) {
    let crc = rarkit::checksum::crc32(&a[start + 4..end]);
    a[start..start + 4].copy_from_slice(&crc.to_le_bytes());
}

/// The archive with the main flag cleared where `clear` says so and
/// `a.txt` declared [`DECLARED`] bytes, in a size field of the same width.
fn edited(genuine: &[u8], clear: bool) -> Vec<u8> {
    let mut a = genuine.to_vec();
    let hs = heads(genuine);
    let (start, end, _, fields) = *hs.iter().find(|h| h.2 == 1).expect("main");
    if clear {
        assert!(a[fields] < 0x80 && a[fields] & 0x04 != 0);
        a[fields] &= !0x04;
        recrc(&mut a, start, end);
    }
    let (start, end, _, fields) = *hs.iter().find(|h| h.2 == 2).expect("a.txt");
    let (_, size_at) = vint(&a, fields);
    let (was, after) = vint(&a, size_at);
    assert_eq!(was, TRUE as u64);
    assert_eq!(after - size_at, 4, "four bytes either way");
    let mut v = DECLARED;
    for (i, byte) in a[size_at..after].iter_mut().enumerate() {
        *byte = (v & 0x7f) as u8 | if i < 3 { 0x80 } else { 0 };
        v >>= 7;
    }
    recrc(&mut a, start, end);
    a
}

/// Each closed member: its name, its verdict and its bytes.
type Closed = Arc<Mutex<Vec<(String, Option<bool>, Vec<u8>)>>>;

struct Keep(Closed, bool);

impl Sink for Keep {
    type Out = Vec<u8>;
    fn open(&mut self, m: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        Ok(if self.1 && m.name != b"b.txt" {
            Disposition::Skip
        } else {
            Disposition::Write(Vec::new())
        })
    }
    fn close(&mut self, m: &MemberInfo<'_>, o: Option<Vec<u8>>, v: &MemberOutcome) -> Result<()> {
        self.0.lock().unwrap().push((
            String::from_utf8_lossy(m.name).into_owned(),
            v.checksum_ok,
            o.unwrap_or_default(),
        ));
        Ok(())
    }
}

/// AG sweep 3.4: `b.txt` comes out whole and good, every member wanted
/// and `b.txt` alone, at one worker and at the default, under the flag as
/// written (the control) and cleared.
#[test]
fn a_head_whose_surplus_passes_its_declared_ring_keeps_its_front() {
    let truth = text();
    let genuine = written(&truth);
    let mut wrong = Vec::new();
    for clear in [false, true] {
        let arm = edited(&genuine, clear);
        for only_b in [false, true] {
            for width in [Some(1), None] {
                let at = format!("clear {clear} only b {only_b} width {width:?}");
                let got = Arc::new(Mutex::new(Vec::new()));
                let sources: Vec<Arc<dyn RangeSource>> = vec![Arc::new(arm.clone())];
                let _ = extract(
                    sources,
                    &ReadOptions::default().with_workers(width),
                    &mut Keep(Arc::clone(&got), only_b),
                    &mut (),
                );
                let got = got.lock().unwrap();
                match got.iter().find(|m| m.0 == "b.txt") {
                    Some((_, ok, bytes)) if *ok == Some(true) && *bytes == truth => {}
                    Some((_, ok, bytes)) => wrong.push(format!(
                        "{at}: b.txt {ok:?}, {} bytes, true {}",
                        bytes.len(),
                        *bytes == truth
                    )),
                    None => wrong.push(format!("{at}: b.txt never closed")),
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Writes the cleared arm for the reference to test (`unrar t`); not a
/// check of its own.
#[test]
#[ignore]
fn write_the_cleared_arm() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/rar5-head-ring");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("cleared.rar"), edited(&written(&text()), true)).unwrap();
    std::fs::write(dir.join("kept.rar"), edited(&written(&text()), false)).unwrap();
    std::fs::write(dir.join("b.txt"), text()).unwrap();
}
