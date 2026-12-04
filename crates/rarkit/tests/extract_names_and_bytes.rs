//! Two things the reader's extraction reports, pinned on the genuine
//! `solid_dictionary_and_bit/s5-md128k.rar` (rar 7.23, `rar a -m3 -s
//! -md128k -ma5`, six members of about 62 KB; `make.sh` beside it):
//!
//! - a source that ends inside an UNSPLIT member is an error that names
//!   the member, through `extract` at one worker and at the default width
//!   and through `extract_parallel` alike (spec F 8: an error names the
//!   member it arose in);
//! - `ExtractReport::bytes` counts every byte the engine DECODED, the
//!   members a sink skipped but that were decoded to carry a solid chain
//!   included (spec F 3.6.3 item 5); the field's rustdoc says so.

use std::sync::{Arc, Mutex};

use rarkit::{
    extract, extract_parallel, Disposition, ErrorKind, MemberInfo, MemberOutcome, ParallelSink,
    RangeSource, ReadOptions, Result, Sink,
};

const S5: &[u8] = include_bytes!("solid_dictionary_and_bit/s5-md128k.rar");

/// The members' names and unpacked sizes, as `unrar lt` lists them.
const MEMBERS: [(&str, u64); 6] = [
    ("part0.txt", 62265),
    ("part1.txt", 62142),
    ("part2.txt", 62262),
    ("part3.txt", 62206),
    ("part4.txt", 62180),
    ("part5.txt", 62227),
];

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

/// Where each file header's data area lies (spec F 3.2's block layout).
fn data_areas(a: &[u8]) -> Vec<(usize, usize)> {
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
            data = vint(a, k).0;
        }
        if kind == 2 {
            out.push((end, end + data as usize));
        }
        if kind == 5 {
            break;
        }
        at = end + data as usize;
    }
    out
}

struct Keep;

impl Sink for Keep {
    type Out = Vec<u8>;

    fn open(&mut self, _: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        Ok(Disposition::Write(Vec::new()))
    }

    fn close(&mut self, _: &MemberInfo<'_>, _: Option<Vec<u8>>, _: &MemberOutcome) -> Result<()> {
        Ok(())
    }
}

struct Shared;

impl ParallelSink for Shared {
    type Out = Vec<u8>;

    fn open(&self, _: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        Ok(Disposition::Write(Vec::new()))
    }

    fn close(&self, _: &MemberInfo<'_>, _: Option<Vec<u8>>, _: &MemberOutcome) -> Result<()> {
        Ok(())
    }
}

/// The archive cut in the middle of `part3.txt`'s packed bytes: every
/// route ends with `Truncated`, and the error names `part3.txt`.
#[test]
fn a_source_ending_inside_an_unsplit_member_names_it() {
    let areas = data_areas(S5);
    assert_eq!(areas.len(), 6);
    let (start, end) = areas[3];
    assert!(end - start > 64, "a member with packed bytes to cut");
    let cut = S5[..start + (end - start) / 2].to_vec();
    for route in ["extract -mt1", "extract default", "extract_parallel 4"] {
        let source: Arc<dyn RangeSource> = Arc::new(cut.clone());
        let ended = match route {
            "extract_parallel 4" => {
                extract_parallel(vec![source], &ReadOptions::default(), &Shared, 4)
            }
            _ => extract(
                vec![source],
                &ReadOptions::default().with_workers((route == "extract -mt1").then_some(1)),
                &mut Keep,
                &mut (),
            ),
        };
        let err = ended.expect_err(route);
        assert!(
            matches!(err.kind(), ErrorKind::Truncated),
            "{route}: {err:?}"
        );
        assert_eq!(
            err.member().map(String::from_utf8_lossy).as_deref(),
            Some("part3.txt"),
            "{route}: {err:?}"
        );
    }
}

/// Wants only the members whose names are in `wanted`.
struct Select {
    wanted: &'static [&'static str],
    got: Vec<(String, u64)>,
}

impl Sink for Select {
    type Out = Vec<u8>;

    fn open(&mut self, member: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        let name = String::from_utf8_lossy(member.name);
        if self.wanted.contains(&name.as_ref()) {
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
            assert_eq!(outcome.checksum_ok, Some(true));
            self.got.push((
                String::from_utf8_lossy(member.name).into(),
                out.len() as u64,
            ));
        }
        Ok(())
    }
}

#[derive(Default)]
struct SelectShared(Mutex<Vec<(String, u64)>>);

impl ParallelSink for SelectShared {
    type Out = Vec<u8>;

    fn open(&self, member: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        if member.name == b"part5.txt" {
            Ok(Disposition::Write(Vec::new()))
        } else {
            Ok(Disposition::Skip)
        }
    }

    fn close(
        &self,
        member: &MemberInfo<'_>,
        out: Option<Vec<u8>>,
        outcome: &MemberOutcome,
    ) -> Result<()> {
        if let Some(out) = out {
            assert_eq!(outcome.checksum_ok, Some(true));
            self.0.lock().expect("the sink's lock").push((
                String::from_utf8_lossy(member.name).into(),
                out.len() as u64,
            ));
        }
        Ok(())
    }
}

/// Only `part5.txt` reaches the sink, and the five members in
/// front of it are decoded to carry the chain; `bytes` counts all six.
/// Every member wanted counts the same six.
#[test]
fn report_bytes_count_the_members_decoded_to_carry_the_chain() {
    let all: u64 = MEMBERS.iter().map(|(_, n)| n).sum();
    for workers in [Some(1), None] {
        let options = ReadOptions::default().with_workers(workers);
        let mut sink = Select {
            wanted: &["part5.txt"],
            got: Vec::new(),
        };
        let source: Arc<dyn RangeSource> = Arc::new(S5.to_vec());
        let report = extract(vec![source], &options, &mut sink, &mut ()).expect("reads whole");
        assert_eq!(sink.got, [("part5.txt".to_string(), 62227)], "{workers:?}");
        assert_eq!(report.bytes, all, "{workers:?}: the chain decoded whole");
        assert_eq!(report.checksum_failures, 0);

        let mut sink = Select {
            wanted: &[
                "part0.txt",
                "part1.txt",
                "part2.txt",
                "part3.txt",
                "part4.txt",
                "part5.txt",
            ],
            got: Vec::new(),
        };
        let source: Arc<dyn RangeSource> = Arc::new(S5.to_vec());
        let report = extract(vec![source], &options, &mut sink, &mut ()).expect("reads whole");
        assert_eq!(sink.got.len(), 6);
        assert_eq!(report.bytes, all, "{workers:?}: every member wanted");
    }
    let sink = SelectShared::default();
    let source: Arc<dyn RangeSource> = Arc::new(S5.to_vec());
    let report =
        extract_parallel(vec![source], &ReadOptions::default(), &sink, 4).expect("reads whole");
    assert_eq!(
        *sink.0.lock().expect("the sink's lock"),
        [("part5.txt".to_string(), 62227)]
    );
    assert_eq!(
        report.bytes, all,
        "extract_parallel: the chain decoded whole"
    );
}
