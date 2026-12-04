//! Extraction from a slice of opened `Archive`s reuses their parsed
//! headers (SPEC-API 3.2, the `Volumes` docs): it reads no header again,
//! only member data, and it says and writes exactly what extraction from
//! the raw sources says and writes, under the open's options and under
//! options that differ from them, through the walk and the pool, solid
//! and over volumes. Where the opened archive cannot be replayed (an
//! enciphered header, a damaged one, options that walk the volume
//! differently) the volume is read as a raw one, with the same answers.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rarkit::{
    extract, extract_parallel, Archive, Disposition, HostOs, MemberInfo, MemberOutcome, MemberSpec,
    ParallelSink, Password, Payload, RangeSource, ReadOptions, Result, Sink, WriteMethod,
    WriteOptions, Writer,
};

/// A source that logs every read as (offset, length asked, length given).
struct Logged {
    data: Vec<u8>,
    log: Mutex<Vec<(u64, usize, usize)>>,
}

impl Logged {
    fn new(data: Vec<u8>) -> Arc<Logged> {
        Arc::new(Logged {
            data,
            log: Mutex::default(),
        })
    }
    fn take(&self) -> Vec<(u64, usize, usize)> {
        std::mem::take(&mut *self.log.lock().unwrap())
    }
}

impl RangeSource for Logged {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.data.read_at(offset, buf)?;
        self.log.lock().unwrap().push((offset, buf.len(), n));
        Ok(n)
    }
    fn available(&self) -> u64 {
        self.data.len() as u64
    }
    fn len(&self) -> Option<u64> {
        Some(self.data.len() as u64)
    }
}

/// Everything a sink is told, in order, and every member's bytes.
#[derive(Debug, Default, PartialEq)]
struct Told {
    closes: Vec<(String, Option<bool>, u64, bool, u32)>,
    written: BTreeMap<String, Vec<u8>>,
}

#[derive(Default)]
struct Collect {
    told: Arc<Mutex<Told>>,
}

struct Into {
    name: String,
    told: Arc<Mutex<Told>>,
}

impl Write for Into {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let mut told = self.told.lock().unwrap();
        told.written
            .entry(self.name.clone())
            .or_default()
            .extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Collect {
    fn open_one(&self, member: &MemberInfo<'_>) -> Disposition<Into> {
        if member.redirection.is_some() {
            return Disposition::Verify;
        }
        Disposition::Write(Into {
            name: String::from_utf8_lossy(member.name).into_owned(),
            told: Arc::clone(&self.told),
        })
    }
    fn close_one(&self, member: &MemberInfo<'_>, outcome: &MemberOutcome) {
        self.told.lock().unwrap().closes.push((
            String::from_utf8_lossy(member.name).into_owned(),
            outcome.checksum_ok,
            outcome.bytes,
            outcome.password_refused,
            outcome.fragment_mismatches,
        ));
    }
}

impl Sink for Collect {
    type Out = Into;
    fn open(&mut self, member: &MemberInfo<'_>) -> Result<Disposition<Into>> {
        Ok(self.open_one(member))
    }
    fn close(&mut self, member: &MemberInfo<'_>, _: Option<Into>, o: &MemberOutcome) -> Result<()> {
        self.close_one(member, o);
        Ok(())
    }
}

impl ParallelSink for Collect {
    type Out = Into;
    fn open(&self, member: &MemberInfo<'_>) -> Result<Disposition<Into>> {
        Ok(self.open_one(member))
    }
    fn close(&self, member: &MemberInfo<'_>, _: Option<Into>, o: &MemberOutcome) -> Result<()> {
        self.close_one(member, o);
        Ok(())
    }
}

/// What one extraction said: its result and what the sink was told. The
/// pool closes members as they finish, so its closes are compared sorted.
#[derive(Debug, PartialEq)]
struct Said {
    result: String,
    closes: Vec<(String, Option<bool>, u64, bool, u32)>,
    /// Each member's bytes, as their length and an FNV-1a digest.
    written: BTreeMap<String, (usize, u64)>,
}

fn digest(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

fn said<T: std::fmt::Debug>(result: Result<T>, sink: Collect, sort: bool) -> Said {
    let result = match result {
        Ok(_) => "ok".to_string(),
        Err(e) => format!("{:?} {e}", e.kind()),
    };
    let mut told = std::mem::take(&mut *sink.told.lock().unwrap());
    if sort {
        told.closes.sort();
    }
    let written = told
        .written
        .iter()
        .map(|(name, bytes)| (name.clone(), (bytes.len(), digest(bytes))))
        .collect();
    Said {
        result,
        closes: told.closes,
        written,
    }
}

fn serial<V: rarkit::Volumes>(volumes: V, opts: &ReadOptions) -> Said {
    let mut sink = Collect::default();
    let result = extract(volumes, opts, &mut sink, &mut ());
    said(
        result.map(|r| (r.members, r.bytes, r.checksum_failures, r.damaged_headers)),
        sink,
        false,
    )
}

fn pooled<V: rarkit::Volumes>(volumes: V, opts: &ReadOptions) -> Said {
    let sink = Collect::default();
    let result = extract_parallel(volumes, opts, &sink, 4);
    said(
        result.map(|r| (r.members, r.bytes, r.checksum_failures, r.damaged_headers)),
        sink,
        true,
    )
}

/// The default options with one change.
fn with(change: impl FnOnce(&mut ReadOptions)) -> ReadOptions {
    let mut opts = ReadOptions::default();
    change(&mut opts);
    opts
}

fn spec(name: &str, data: &[u8]) -> MemberSpec<'static> {
    let name: &'static [u8] = Box::leak(name.as_bytes().to_vec().into_boxed_slice());
    let data: &'static [u8] = Box::leak(data.to_vec().into_boxed_slice());
    MemberSpec {
        name,
        payload: Payload::Bytes(data),
        mtime: None,
        attributes: 0,
        host_os: HostOs::Unix,
        is_directory: false,
    }
}

/// Deterministic bytes, compressible by half or so.
fn text(seed: u64, n: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            b"abcdefgh  \n"[(x % 11) as usize]
        })
        .collect()
}

/// A set this crate's writer makes: one archive, or volumes of `per`.
fn written(opts: WriteOptions, members: &[(String, Vec<u8>)], per: Option<u64>) -> Vec<Vec<u8>> {
    let mut writer = Writer::new(WriteOptions {
        volume_size: per,
        workers: Some(1),
        ..opts
    })
    .expect("options");
    for (name, data) in members {
        writer.add(spec(name, data)).expect("add");
    }
    if per.is_none() {
        let mut one = Vec::new();
        writer.finish_into(&mut one).expect("finish");
        return vec![one];
    }
    let mut out: Vec<Vec<u8>> = Vec::new();
    writer.finish_volumes(&mut out).expect("finish");
    out
}

fn empties(n: usize) -> Vec<(String, Vec<u8>)> {
    (0..n)
        .map(|i| (format!("dir/member-{i:04}.dat"), Vec::new()))
        .collect()
}

fn mixed() -> Vec<(String, Vec<u8>)> {
    [
        0usize, 1, 37, 4095, 4096, 4097, 20_000, 300_000, 0, 9, 70_000,
    ]
    .iter()
    .enumerate()
    .map(|(i, &n)| (format!("m{i:02}.txt"), text(i as u64 + 1, n)))
    .collect()
}

fn compressed() -> WriteOptions {
    WriteOptions {
        method: WriteMethod::Compressed {
            level: 3,
            dictionary: None,
        },
        ..WriteOptions::default()
    }
}

/// The sources, logged, and the archives opened over them with `open`.
fn opened(volumes: &[Vec<u8>], open: &ReadOptions) -> (Vec<Arc<Logged>>, Vec<Archive>) {
    let logged: Vec<Arc<Logged>> = volumes.iter().map(|v| Logged::new(v.clone())).collect();
    let archives = logged
        .iter()
        .map(|l| Archive::open(Arc::clone(l) as Arc<dyn RangeSource>, open).expect("open"))
        .collect();
    for l in &logged {
        l.take();
    }
    (logged, archives)
}

fn raw(logged: &[Arc<Logged>]) -> Vec<Arc<dyn RangeSource>> {
    logged
        .iter()
        .map(|l| Arc::clone(l) as Arc<dyn RangeSource>)
        .collect()
}

/// Every member's data range in one volume, from the archive's own
/// blocks, empty ones included: the solid chain's look-ahead reads from
/// an empty member's data start as the raw walk does.
fn data_ranges(archive: &Archive) -> Vec<std::ops::Range<u64>> {
    archive.members().map(|m| m.data).collect()
}

/// The issue as found: 200 empty stored members, opened, then extracted
/// from the raw source and from the opened archive. The raw path reads
/// its headers; the opened one reads nothing at all, through either
/// driver, and both say the same.
#[test]
fn an_opened_archive_of_empty_members_is_extracted_without_a_read() {
    let set = written(WriteOptions::default(), &empties(200), None);
    let opts = ReadOptions::default();
    let (logged, archives) = opened(&set, &opts);
    let from_raw = serial(raw(&logged), &opts);
    assert!(
        !logged[0].take().is_empty(),
        "the raw walk reads its headers"
    );
    let from_opened = serial(&archives[..], &opts);
    assert_eq!(logged[0].take(), vec![], "opened: no read");
    assert_eq!(from_raw, from_opened);
    assert_eq!(from_raw.closes.len(), 200);
    let pooled_raw = pooled(raw(&logged), &opts);
    logged[0].take();
    let pooled_opened = pooled(&archives[..], &opts);
    assert_eq!(logged[0].take(), vec![], "opened, pooled: no read");
    assert_eq!(pooled_raw, pooled_opened);
}

/// Members with data: the opened path reads only where member data is,
/// never more often than the raw path, and writes the same bytes. Stored
/// and compressed, solid and not, one archive and volumes, both drivers.
#[test]
fn an_opened_archive_reads_member_data_only() {
    let shapes: Vec<(&str, WriteOptions, Option<u64>)> = vec![
        ("stored", WriteOptions::default(), None),
        ("compressed", compressed(), None),
        (
            "solid",
            WriteOptions {
                solid: true,
                ..compressed()
            },
            None,
        ),
        ("stored volumes", WriteOptions::default(), Some(64 * 1024)),
        ("compressed volumes", compressed(), Some(48 * 1024)),
        (
            "solid volumes",
            WriteOptions {
                solid: true,
                ..compressed()
            },
            Some(40 * 1024),
        ),
        (
            "rar4 volumes",
            WriteOptions {
                format: rarkit::WriteFormat::Rar4(rarkit::Rar4Version::V30),
                filters: rarkit::FilterPolicy::Off,
                ..compressed()
            },
            Some(40 * 1024),
        ),
    ];
    let opts = ReadOptions::default();
    for (shape, write, per) in shapes {
        let set = written(write, &mixed(), per);
        if per.is_some() {
            assert!(set.len() >= 2, "{shape}: {} volumes", set.len());
        }
        let (logged, archives) = opened(&set, &opts);
        for driver in ["walk", "pool"] {
            let from_raw = match driver {
                "walk" => serial(raw(&logged), &opts),
                _ => pooled(raw(&logged), &opts),
            };
            let raw_logs: Vec<Vec<(u64, usize, usize)>> = logged.iter().map(|l| l.take()).collect();
            let raw_reads: usize = raw_logs.iter().map(Vec::len).sum();
            let from_opened = match driver {
                "walk" => serial(&archives[..], &opts),
                _ => pooled(&archives[..], &opts),
            };
            assert_eq!(from_raw, from_opened, "{shape} {driver}");
            assert_eq!(from_raw.result, "ok", "{shape} {driver}");
            let mut opened_reads = 0;
            for (volume, (l, archive)) in logged.iter().zip(&archives).enumerate() {
                let ranges = data_ranges(archive);
                for (at, asked, got) in l.take() {
                    opened_reads += 1;
                    assert!(
                        got == 0
                            || ranges.iter().any(|d| d.contains(&at) || d.start == at)
                            || raw_logs[volume].contains(&(at, asked, got)),
                        "{shape} {driver}: volume {volume} read at {at} ({asked} asked, \
                         {got} given) begins in no member's data and the raw path did \
                         not make it: {ranges:?}"
                    );
                }
            }
            assert!(
                opened_reads <= raw_reads,
                "{shape} {driver}: {opened_reads} reads opened, {raw_reads} raw"
            );
        }
    }
}

/// Options that differ from the open's: an extraction that searches less
/// far than the open found the signature, one that reads through damage,
/// one with a named memory budget, and archives opened under options the
/// extraction does not share. Each says what the raw path says.
#[test]
fn options_that_differ_from_the_open_say_what_the_raw_path_says() {
    let mut sfx = vec![0x4d; 3000];
    sfx.extend_from_slice(&written(compressed(), &mixed(), None)[0]);
    let plain = written(compressed(), &mixed(), None).remove(0);
    let opens = [
        ReadOptions::default(),
        with(|o| o.read_damaged = true),
        with(|o| o.tolerant_tail = true),
    ];
    let extracts = [
        ReadOptions::default(),
        with(|o| o.sfx_scan = 0),
        with(|o| o.sfx_scan = 2999),
        with(|o| o.sfx_scan = 3000),
        with(|o| o.read_damaged = true),
        with(|o| o.memory = rarkit::MemoryPolicy::from_limit(64 << 20)),
    ];
    for bytes in [&sfx, &plain] {
        for open in &opens {
            let (logged, archives) = opened(std::slice::from_ref(bytes), open);
            for opts in &extracts {
                let from_raw = serial(raw(&logged), opts);
                let from_opened = serial(&archives[..], opts);
                assert_eq!(from_raw, from_opened, "open {open:?}\nextract {opts:?}");
                let from_raw = pooled(raw(&logged), opts);
                let from_opened = pooled(&archives[..], opts);
                assert_eq!(
                    from_raw, from_opened,
                    "pooled: open {open:?}\nextract {opts:?}"
                );
                logged[0].take();
            }
        }
    }
}

/// An enciphered archive, headers and all, is read as a raw volume would
/// be: its tables hold no cipher record, so nothing is replayed, and the
/// answers are the raw path's.
#[test]
fn an_enciphered_archive_falls_back_to_the_raw_walk() {
    for encrypt_headers in [false, true] {
        let set = written(
            WriteOptions {
                password: Some(Password::from("opened")),
                encrypt_headers,
                ..compressed()
            },
            &mixed(),
            None,
        );
        let opts = with(|o| o.password = Some(Password::from("opened")));
        let (logged, archives) = opened(&set, &opts);
        let from_raw = serial(raw(&logged), &opts);
        let mut raw_reads = logged[0].take();
        let from_opened = serial(&archives[..], &opts);
        // The same reads; the decode-ahead's order is its threads'.
        let mut opened_reads = logged[0].take();
        raw_reads.sort();
        opened_reads.sort();
        assert_eq!(opened_reads, raw_reads, "headers {encrypt_headers}");
        assert_eq!(from_raw, from_opened, "headers {encrypt_headers}");
        assert_eq!(from_raw.result, "ok");
    }
}

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "vendor" || name == "target" {
            continue;
        }
        if path.is_dir() {
            files(&path, out);
        } else if ![".py", ".md", ".txt", ".tsv", ".sh", ".json", ".rs", ".toml"]
            .iter()
            .any(|ext| name.ends_with(ext))
        {
            out.push(path);
        }
    }
}

/// Every archive file of this repository's test trees, each volume on its
/// own (a later volume alone is an error, and the same error): the opened
/// path says and writes what the raw path does, through both drivers.
#[test]
fn every_repository_archive_extracts_the_same_opened_or_raw() {
    let root = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
    let mut paths = Vec::new();
    for dir in ["crates/rarkit/tests", "fixtures", "specs/vectors-F"] {
        files(&root.join(dir), &mut paths);
    }
    paths.sort();
    let mut compared = 0;
    for path in &paths {
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        if bytes.len() > 8 << 20 {
            continue;
        }
        let opts = ReadOptions::default();
        let (logged, archives) = opened_or_none(&bytes, &opts);
        let Some(archives) = archives else {
            continue;
        };
        compared += 1;
        let name = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .display()
            .to_string();
        assert_eq!(
            serial(raw(&logged), &opts),
            serial(&archives[..], &opts),
            "{name}"
        );
        assert_eq!(
            pooled(raw(&logged), &opts),
            pooled(&archives[..], &opts),
            "{name} pooled"
        );
    }
    assert!(compared >= 300, "{compared} archives compared");
}

fn opened_or_none(bytes: &[u8], open: &ReadOptions) -> (Vec<Arc<Logged>>, Option<Vec<Archive>>) {
    let logged = vec![Logged::new(bytes.to_vec())];
    let archive = Archive::open(Arc::clone(&logged[0]) as Arc<dyn RangeSource>, open).ok();
    (logged, archive.map(|a| vec![a]))
}
