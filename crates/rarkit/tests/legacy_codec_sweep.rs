//! The older codecs' answers to bug sweep items 4.1 to 4.7 (RAR 3 and its
//! text model, RAR 2.0 and RAR 1.x), each shown on archives read through
//! the public API.

use std::sync::{Arc, Mutex};

use rarkit::{
    extract, extract_parallel, Disposition, MemberInfo, MemberOutcome, ParallelSink, RangeSource,
    ReadOptions, Sink,
};

fn vector(path: &str) -> Vec<u8> {
    let path = format!("{}/../../specs/{path}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// One member as it closed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Came {
    name: String,
    data: Vec<u8>,
    checksum_ok: Option<bool>,
    bytes: u64,
    declared: Option<u64>,
}

#[derive(Default)]
struct Keep(Mutex<Vec<Came>>);

impl Keep {
    fn closed(&self, member: &MemberInfo<'_>, out: Option<Vec<u8>>, outcome: &MemberOutcome) {
        self.0.lock().expect("lock").push(Came {
            name: member.name_lossy().into_owned(),
            data: out.unwrap_or_default(),
            checksum_ok: outcome.checksum_ok,
            bytes: outcome.bytes,
            declared: member.unpacked_size,
        });
    }
}

impl Sink for Keep {
    type Out = Vec<u8>;

    fn open(&mut self, _: &MemberInfo<'_>) -> rarkit::Result<Disposition<Vec<u8>>> {
        Ok(Disposition::Write(Vec::new()))
    }

    fn close(
        &mut self,
        member: &MemberInfo<'_>,
        out: Option<Vec<u8>>,
        outcome: &MemberOutcome,
    ) -> rarkit::Result<()> {
        self.closed(member, out, outcome);
        Ok(())
    }
}

impl ParallelSink for Keep {
    type Out = Vec<u8>;

    fn open(&self, _: &MemberInfo<'_>) -> rarkit::Result<Disposition<Vec<u8>>> {
        Ok(Disposition::Write(Vec::new()))
    }

    fn close(
        &self,
        member: &MemberInfo<'_>,
        out: Option<Vec<u8>>,
        outcome: &MemberOutcome,
    ) -> rarkit::Result<()> {
        self.closed(member, out, outcome);
        Ok(())
    }
}

/// Every read path over one archive, labelled: the members in archive
/// order (by name for the parallel path) and the operation's error.
fn every_path(bytes: &[u8]) -> Vec<(String, Vec<Came>, Option<rarkit::Error>)> {
    let source = || -> Vec<Arc<dyn RangeSource>> { vec![Arc::new(bytes.to_vec())] };
    let mut reads = Vec::new();
    for workers in [None, Some(1)] {
        let mut keep = Keep::default();
        let options = ReadOptions::default().with_workers(workers);
        let error = extract(source(), &options, &mut keep, &mut ()).err();
        let came = keep.0.into_inner().expect("lock");
        reads.push((format!("workers {workers:?}"), came, error));
    }
    let keep = Keep::default();
    let error = extract_parallel(source(), &ReadOptions::default(), &keep, 2).err();
    let mut came = keep.0.into_inner().expect("lock");
    came.sort_by_key(|member| member.name.clone());
    reads.push(("extract_parallel, 2 wide".to_owned(), came, error));
    reads
}

/// The file headers of an archive in the older container, as offsets of
/// each header's first byte (its CRC), walked block by block.
fn rar4_file_headers(bytes: &[u8]) -> Vec<usize> {
    let u16_at = |at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]);
    let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4"));
    let mut at = 0;
    let mut found = Vec::new();
    while at + 7 <= bytes.len() {
        let kind = bytes[at + 2];
        let flags = u16_at(at + 3);
        let size = usize::from(u16_at(at + 5));
        let data = if flags & 0x8000 != 0 {
            u32_at(at + 7) as usize
        } else {
            0
        };
        if kind == 0x74 {
            found.push(at);
        }
        if kind == 0x7b {
            break;
        }
        at += size + data;
    }
    found
}

/// Raise the declared unpacked size of the file header at `at` by `more`,
/// and write the header's CRC again over the change: the member is the
/// writer's own in every other byte.
fn declare_more(bytes: &mut [u8], at: usize, more: u32) {
    let size = usize::from(u16::from_le_bytes([bytes[at + 5], bytes[at + 6]]));
    let field = at + 11;
    let declared = u32::from_le_bytes(bytes[field..field + 4].try_into().expect("4"));
    bytes[field..field + 4].copy_from_slice(&(declared + more).to_le_bytes());
    let crc = crc32fast::hash(&bytes[at + 2..at + size]) as u16;
    bytes[at..at + 2].copy_from_slice(&crc.to_le_bytes());
}

/// Item 4.1: a member of the text model whose declared size is larger than
/// its data yields ends at escape code 2 short of that size (spec I 3.3,
/// `EndedShort`). The bytes produced before it are delivered and the
/// member is judged by its checksum (spec F 4.2, "A member that ends
/// short", rule 1): here the CRC32 is the writer's, of the true bytes, so
/// the member is GOOD with its true bytes, and the chain goes on (rule 4).
/// Every member of each archive is raised in turn, by 1 and by 5,000, as
/// the reference was probed (spec I 3.3: reported OK, exit 0).
#[test]
fn a_ppm_member_declared_too_long_is_judged_by_its_checksum() {
    for archive in [
        "vectors-I/archives/i06_solid3.rar",
        "vectors-I/archives/i07_nonsolid3.rar",
        "vectors-I/archives/i12_one.rar",
        "vectors-I/archives/i13_empty_and_one.rar",
    ] {
        let genuine = vector(archive);
        let truth = every_path(&genuine);
        let (_, truth, error) = &truth[0];
        assert!(error.is_none(), "{archive}: the genuine archive reads");
        for (index, &at) in rar4_file_headers(&genuine).iter().enumerate() {
            if truth[index].data.is_empty() {
                // A member of zero bytes has no text model data to end.
                continue;
            }
            for more in [1, 5_000] {
                let mut altered = genuine.clone();
                declare_more(&mut altered, at, more);
                for (path, came, error) in every_path(&altered) {
                    let case = format!("{archive}, member {index} plus {more}, {path}");
                    assert!(error.is_none(), "{case}: ended in {error:?}");
                    let mut came = came;
                    if path.starts_with("extract_parallel") {
                        came.sort_by_key(|member| truth.iter().position(|t| t.name == member.name));
                    }
                    assert_eq!(came.len(), truth.len(), "{case}");
                    for (got, want) in came.iter().zip(truth) {
                        assert_eq!(got.name, want.name, "{case}");
                        assert_eq!(got.checksum_ok, Some(true), "{case}: {}", got.name);
                        assert_eq!(got.data, want.data, "{case}: {}", got.name);
                        assert_eq!(got.bytes, want.data.len() as u64, "{case}");
                    }
                    let raised = &came[index];
                    assert_eq!(
                        raised.declared,
                        Some(truth[index].data.len() as u64 + u64::from(more)),
                        "{case}"
                    );
                }
            }
        }
    }
}

/// An archive of `copies` members, each a copy of the one member of the
/// genuine single-member archive `one` (its marker and main header, its
/// file block `copies` times over, its end block): independent members,
/// none solid, all the same size and the same text model.
fn many_of(one: &[u8], copies: usize) -> Vec<u8> {
    let at = rar4_file_headers(one)[0];
    let size = usize::from(u16::from_le_bytes([one[at + 5], one[at + 6]]));
    let packed = u32::from_le_bytes(one[at + 7..at + 11].try_into().expect("4")) as usize;
    let end = at + size + packed;
    let mut out = one[..at].to_vec();
    for _ in 0..copies {
        out.extend_from_slice(&one[at..end]);
    }
    out.extend_from_slice(&one[end..]);
    out
}

/// Item 4.2: a member's text model arena (128 MiB here, from its START
/// block: spec I 3.2) is known only once its decode begins, so admission
/// cannot price it. Several workers each starting one must still keep the
/// operation inside a NAMED `working_limit`, which is a hard ceiling at
/// every width (API 8.4.1), and the bytes delivered must not depend on the
/// width (8.4.1 item 3): every member is still good.
#[test]
fn text_model_arenas_on_several_workers_keep_a_named_limit() {
    let one = vector("vectors-I/archives/sweep_m128.rar");
    let archive = many_of(&one, 8);
    let limit = 200u64 << 20;
    let options = || ReadOptions::default().with_memory(rarkit::MemoryPolicy::from_limit(limit));
    let source = || -> Vec<Arc<dyn RangeSource>> { vec![Arc::new(archive.clone())] };
    let check = |path: &str, report: rarkit::ExtractReport, came: Vec<Came>| {
        assert_eq!(came.len(), 8, "{path}");
        for member in &came {
            assert_eq!(member.checksum_ok, Some(true), "{path}: {}", member.name);
            assert_eq!(member.bytes, 3_000, "{path}");
        }
        assert!(
            report.peak_working_memory <= limit,
            "{path}: peak {} over the limit {limit}",
            report.peak_working_memory
        );
    };
    for workers in [Some(1), Some(4), None] {
        let mut keep = Keep::default();
        let report = extract(
            source(),
            &options().with_workers(workers),
            &mut keep,
            &mut (),
        )
        .expect("extract");
        check(
            &format!("extract, workers {workers:?}"),
            report,
            keep.0.into_inner().expect("lock"),
        );
    }
    for width in [2, 4] {
        let keep = Keep::default();
        let report =
            extract_parallel(source(), &options(), &keep, width).expect("extract_parallel");
        check(
            &format!("extract_parallel, {width} wide"),
            report,
            keep.0.into_inner().expect("lock"),
        );
    }
}
