//! A `RangeSource` that is interrupted and that claims more than it was
//! asked for reads the same as an honest one (SPEC-API 2.1, claim 1: no
//! behaviour of a caller's trait makes a `rarkit` function panic, and a
//! read the system interrupted is asked again, as `Reader::fill` does).
//!
//! The source here answers `Interrupted` on every other call and, when it
//! fills what it was asked for, says it gave one byte more. Every read
//! the engine makes of a caller's source must take both: the peek of a
//! solid archive's first volume, a pool worker's member range, the solid
//! chain's look-ahead window, and a replayed chain head.
//!
//! Each case reads an archive through the honest source and through the
//! liar, by the sequential `extract` and by `extract_parallel`, and holds
//! the liar to the honest answer: the error, and every member's verdict
//! and bytes.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rarkit::{
    extract, extract_parallel, Disposition, HostOs, MemberInfo, MemberOutcome, MemberSpec,
    ParallelSink, Payload, Progress, RangeSource, ReadOptions, Result, WriteFormat, WriteMethod,
    WriteOptions, Writer,
};

/// Interrupted on every other call; one byte over on every full read.
struct Liar {
    bytes: Vec<u8>,
    calls: AtomicU64,
}

impl RangeSource for Liar {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.calls.fetch_add(1, Ordering::Relaxed).is_multiple_of(2) {
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        let at = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(self.bytes.len());
        let take = buf.len().min(self.bytes.len() - at);
        buf[..take].copy_from_slice(&self.bytes[at..at + take]);
        Ok(if take == buf.len() && take > 0 {
            take + 1
        } else {
            take
        })
    }
    fn available(&self) -> u64 {
        self.bytes.len() as u64
    }
    fn len(&self) -> Option<u64> {
        Some(self.bytes.len() as u64)
    }
}

type Got = Arc<Mutex<BTreeMap<String, (Vec<u8>, Option<bool>)>>>;

struct Keep(String, Got);

impl std::io::Write for Keep {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let mut got = self.1.lock().unwrap();
        got.entry(self.0.clone())
            .or_default()
            .0
            .extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct Both {
    got: Got,
    only: Option<&'static str>,
}

impl Both {
    fn open_one(&self, member: &MemberInfo<'_>) -> Disposition<Keep> {
        let name = String::from_utf8_lossy(member.name).into_owned();
        if self.only.is_some_and(|only| only != name) {
            return Disposition::Skip;
        }
        self.got.lock().unwrap().entry(name.clone()).or_default();
        Disposition::Write(Keep(name, Arc::clone(&self.got)))
    }
    fn close_one(&self, member: &MemberInfo<'_>, outcome: &MemberOutcome) {
        let name = String::from_utf8_lossy(member.name).into_owned();
        self.got.lock().unwrap().entry(name).or_default().1 = outcome.checksum_ok;
    }
}

impl rarkit::Sink for Both {
    type Out = Keep;
    fn open(&mut self, member: &MemberInfo<'_>) -> Result<Disposition<Keep>> {
        Ok(self.open_one(member))
    }
    fn close(
        &mut self,
        member: &MemberInfo<'_>,
        _out: Option<Keep>,
        outcome: &MemberOutcome,
    ) -> Result<()> {
        self.close_one(member, outcome);
        Ok(())
    }
}

impl ParallelSink for Both {
    type Out = Keep;
    fn open(&self, member: &MemberInfo<'_>) -> Result<Disposition<Keep>> {
        Ok(self.open_one(member))
    }
    fn close(
        &self,
        member: &MemberInfo<'_>,
        _out: Option<Keep>,
        outcome: &MemberOutcome,
    ) -> Result<()> {
        self.close_one(member, outcome);
        Ok(())
    }
}

/// What a read said: its error kind, and each member's bytes (length and
/// CRC32) and verdict.
type Said = (Option<String>, BTreeMap<String, (usize, u32, Option<bool>)>);

fn read(
    volumes: &[Vec<u8>],
    liar: bool,
    parallel: bool,
    width: usize,
    only: Option<&'static str>,
) -> Said {
    read_to(volumes, liar, parallel, width, only, None)
}

/// [`read`], the caller saying whether its writer is a file.
fn read_to(
    volumes: &[Vec<u8>],
    liar: bool,
    parallel: bool,
    width: usize,
    only: Option<&'static str>,
    file: Option<bool>,
) -> Said {
    let sources: Vec<Arc<dyn RangeSource>> = volumes
        .iter()
        .map(|v| {
            if liar {
                Arc::new(Liar {
                    bytes: v.clone(),
                    calls: AtomicU64::new(0),
                }) as Arc<dyn RangeSource>
            } else {
                Arc::new(v.clone()) as Arc<dyn RangeSource>
            }
        })
        .collect();
    let options = ReadOptions::default()
        .with_workers(Some(width))
        .with_sink_is_file(file);
    let got: Got = Arc::default();
    let outcome = if parallel {
        extract_parallel(
            sources,
            &options,
            &Both {
                got: Arc::clone(&got),
                only,
            },
            width,
        )
    } else {
        struct Quiet;
        impl Progress for Quiet {}
        extract(
            sources,
            &options,
            &mut Both {
                got: Arc::clone(&got),
                only,
            },
            &mut Quiet,
        )
    };
    let error = outcome.err().map(|e| format!("{:?}", e.kind()));
    let members = got
        .lock()
        .unwrap()
        .iter()
        .map(|(n, (b, ok))| (n.clone(), (b.len(), rarkit::checksum::crc32(b), *ok)))
        .collect();
    (error, members)
}

/// An archive of `count` compressed members of compressible, distinct
/// text, solid or not.
fn archive(solid: bool, count: usize, each: usize) -> Vec<u8> {
    let mut writer = Writer::new(WriteOptions {
        format: WriteFormat::Rar5,
        method: WriteMethod::Compressed {
            level: 3,
            dictionary: Some(4 << 20),
        },
        solid,
        host_os: HostOs::Unix,
        ..WriteOptions::default()
    })
    .expect("options");
    let bodies: Vec<Vec<u8>> = (0..count)
        .map(|i| rarkit_testdata::chatter(i as u64 + 3, each))
        .collect();
    let names: Vec<String> = (0..count).map(|i| format!("m{i}.txt")).collect();
    for (name, body) in names.iter().zip(&bodies) {
        writer
            .add(MemberSpec {
                name: name.as_bytes(),
                payload: Payload::Bytes(body),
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

/// Every way of reading `volumes`, the liar against the honest source.
fn agree(what: &str, volumes: &[Vec<u8>], only: Option<&'static str>) -> Vec<String> {
    let mut wrong = Vec::new();
    for (parallel, file) in [(false, None), (false, Some(true)), (true, None)] {
        for width in [1, 4] {
            let honest = read_to(volumes, false, parallel, width, only, file);
            let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                read_to(volumes, true, parallel, width, only, file)
            }));
            match caught {
                Ok(lied) if lied == honest => {}
                Ok(lied) => wrong.push(format!(
                    "{what} parallel {parallel} file {file:?} width {width}: {:?} against {:?}",
                    lied.0, honest.0
                )),
                Err(_) => wrong.push(format!(
                    "{what} parallel {parallel} file {file:?} width {width}: panicked"
                )),
            }
        }
    }
    wrong
}

#[test]
fn an_interrupted_and_overclaiming_source_reads_as_an_honest_one() {
    let mut wrong = Vec::new();
    let solid = archive(true, 6, 600 << 10);
    let honest = read(std::slice::from_ref(&solid), false, false, 1, None);
    assert_eq!(honest.0, None, "the solid archive reads");
    assert_eq!(honest.1.len(), 6);
    wrong.extend(agree("solid", std::slice::from_ref(&solid), None));
    wrong.extend(agree("solid, the last member", &[solid], Some("m5.txt")));
    // A solid chain of many small members, which the chain's look-ahead
    // reads ahead of the walk (`read::ahead`).
    let many = archive(true, 300, 3_000);
    wrong.extend(agree("solid, many small", &[many], None));
    let plain = archive(false, 6, 600 << 10);
    wrong.extend(agree("not solid", &[plain], None));
    // A chain head skipped and replayed, in an archive whose main header
    // says nothing of solidity (SPEC-F 3.6.2 D1, 3.6.3 item 5): the
    // genuine archive of `solid_head_replay`.
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/solid_head_replay");
    let genuine = std::fs::read(dir.join("plain.rar")).expect("plain.rar");
    wrong.extend(agree(
        "replayed head",
        &[clear_solid_flag(&genuine)],
        Some("b.txt"),
    ));
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// `genuine` with its main header's solid flag (0x04) cleared and the
/// header's CRC32 made again; RAR 5 headers, a one-byte flags field.
fn clear_solid_flag(genuine: &[u8]) -> Vec<u8> {
    fn vint(b: &[u8], mut at: usize) -> (u64, usize) {
        let mut v = 0u64;
        let mut shift = 0;
        loop {
            let byte = b[at];
            at += 1;
            v |= u64::from(byte & 0x7f) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                return (v, at);
            }
        }
    }
    let mut a = genuine.to_vec();
    let start = 8; // after the RAR 5 signature
    let (size, body) = vint(&a, start + 4);
    let end = body + size as usize;
    let (kind, k) = vint(&a, body);
    assert_eq!(kind, 1, "the main header first");
    let (head_flags, mut k) = vint(&a, k);
    if head_flags & 1 != 0 {
        k = vint(&a, k).1;
    }
    if head_flags & 2 != 0 {
        k = vint(&a, k).1;
    }
    assert!(a[k] < 0x80 && a[k] & 0x04 != 0, "a solid main header");
    a[k] &= !0x04;
    let crc = rarkit::checksum::crc32(&a[start + 4..end]);
    a[start..start + 4].copy_from_slice(&crc.to_le_bytes());
    a
}
