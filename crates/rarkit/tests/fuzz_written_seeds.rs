//! Seed corpora of archives THIS writer wrote, for the fuzz targets that
//! take a whole archive.
//!
//! The committed seeds of both fuzz trees were the specification vectors
//! and a few hand made inputs: no target started from a RAR 4 family
//! archive this crate compressed, from a solid or encrypted one it wrote,
//! from one of its volumes or from its recovery records. This file is the
//! generator of that corpus, and the check that every archive in it reads
//! back whole before a fuzzer is handed it.
//!
//! The matrix: RAR 5 and the three RAR 4 family versions, every level of
//! the ladder (0 stores), then at one level each of solid, a volume set
//! (its first and its last volume), data encryption, header encryption,
//! recovery records, BLAKE2sp checksums (RAR 5), a comment and the lock,
//! and two combinations. Every archive also gets one DAMAGED copy, the
//! damage picked by its index: a flipped byte in the first header, a
//! flipped byte in the middle, sixteen zeroed bytes at two thirds, or the
//! archive cut at two thirds. The password is `Secret`, which is the one
//! `f_extract_any`, `f_extract_batches` and `f_extract_raw` open with.
//!
//! Where each archive goes, with the target's own prefix in front of it:
//!
//! | target | prefix | which archives |
//! |---|---|---|
//! | `crates/rarkit/fuzz:f_open_any` | chunk, seed (odd: raw), budget | all |
//! | `crates/rarkit/fuzz:f_extract_raw` | chunk, budget, eight refuse bytes | all |
//! | `fuzz:edit_roundtrip` | operation, argument, length | all |
//! | `fuzz:rar5_oracle_reframe` | none | RAR 5, headers not encrypted |
//! | `crates/rarkit/fuzz:rr5_scan` | mode 0 (as is) | RAR 5 with recovery records |
//! | `crates/rarkit/fuzz:legacy_rr_scan` | mode 0 (as is) | RAR 4 family with recovery records |
//!
//! Encryption draws a fresh salt each time, so the corpus is NOT byte
//! for byte reproducible and nothing here holds the committed files to
//! it. Regenerate with
//! `cargo test -p rarkit --test fuzz_written_seeds -- --ignored`, which is
//! `#[ignore]` because it writes into the source tree (it removes every
//! `w-*` file in those six directories first).
//!
//! Width and memory: the default pool for the writer and the calling
//! thread for the reads; every archive is under 24 KiB and the inputs
//! under 12 KiB, so nothing here holds more than a few hundred KiB.

use std::path::PathBuf;
use std::sync::Arc;

use rarkit::{
    extract, Archive, ChecksumKind, Disposition, FilterPolicy, HostOs, MemberInfo, MemberOutcome,
    MemberSpec, Password, Payload, RangeSource, Rar4Version, ReadOptions, Result, Sink,
    WriteFormat, WriteMethod, WriteOptions, Writer,
};

const PASSWORD: &str = "Secret";

/// The four formats, by the short name a seed file carries.
const FORMATS: [(&str, WriteFormat); 4] = [
    ("r5", WriteFormat::Rar5),
    ("v29", WriteFormat::Rar4(Rar4Version::V29)),
    ("v30", WriteFormat::Rar4(Rar4Version::V30)),
    ("v40", WriteFormat::Rar4(Rar4Version::V40)),
];

/// What is put in every archive: text, incompressible bytes, an x86 like
/// run, a repeat, an empty file and a directory.
fn members() -> Vec<(&'static [u8], Vec<u8>, bool)> {
    vec![
        (
            b"text.txt",
            rarkit_testdata::chatter(0x5eed_0001, 3_000),
            false,
        ),
        (b"sub", Vec::new(), true),
        (
            b"sub/rand.bin",
            rarkit_testdata::scramble(0x5eed_0002, 1_500),
            false,
        ),
        (
            b"sub/code.exe",
            rarkit_testdata::machine_like(0x5eed_0003, 3_000),
            false,
        ),
        (b"rep.txt", b"abcabcabcabd".repeat(150), false),
        (b"empty.txt", Vec::new(), false),
    ]
}

/// One archive of the matrix: its name and its volumes (one for a plain
/// archive).
struct Written {
    name: String,
    rar5: bool,
    headers_encrypted: bool,
    recovery: bool,
    volumes: Vec<Vec<u8>>,
}

fn write(name: String, options: WriteOptions) -> Written {
    let rar5 = options.format == WriteFormat::Rar5;
    let headers_encrypted = options.encrypt_headers;
    let recovery = options.recovery_percent.is_some();
    let several = options.volume_size.is_some();
    let data = members();
    let mut writer = Writer::new(options).unwrap_or_else(|e| panic!("{name}: {e}"));
    for (member, bytes, is_directory) in &data {
        writer
            .add(MemberSpec {
                name: member,
                payload: Payload::Bytes(bytes),
                mtime: None,
                attributes: if *is_directory { 0o040755 } else { 0o100644 },
                host_os: HostOs::Unix,
                is_directory: *is_directory,
            })
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    let volumes = if several {
        let mut out: Vec<Vec<u8>> = Vec::new();
        writer
            .finish_volumes(&mut out)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        out
    } else {
        let mut out = Vec::new();
        writer
            .finish_into(&mut out)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        vec![out]
    };
    Written {
        name,
        rar5,
        headers_encrypted,
        recovery,
        volumes,
    }
}

fn base(format: WriteFormat, level: u8) -> WriteOptions {
    WriteOptions {
        format,
        method: if level == 0 {
            WriteMethod::Stored
        } else {
            WriteMethod::Compressed {
                level,
                dictionary: None,
            }
        },
        filters: if format == WriteFormat::Rar5 {
            FilterPolicy::default()
        } else {
            FilterPolicy::Off
        },
        host_os: HostOs::Unix,
        ..WriteOptions::default()
    }
}

/// The whole matrix.
fn corpus() -> Vec<Written> {
    let mut all = Vec::new();
    for (short, format) in FORMATS {
        let rar5 = format == WriteFormat::Rar5;
        for level in 0..=5u8 {
            all.push(write(format!("{short}-m{level}"), base(format, level)));
        }
        let password = || Some(Password::from(PASSWORD));
        let variants: Vec<(&str, WriteOptions)> = vec![
            (
                "m3-solid",
                WriteOptions {
                    solid: true,
                    ..base(format, 3)
                },
            ),
            (
                "m5-solid",
                WriteOptions {
                    solid: true,
                    ..base(format, 5)
                },
            ),
            (
                "m3-vol",
                WriteOptions {
                    volume_size: Some(4_096),
                    ..base(format, 3)
                },
            ),
            (
                "m0-vol",
                WriteOptions {
                    volume_size: Some(4_096),
                    ..base(format, 0)
                },
            ),
            (
                "m3-pw",
                WriteOptions {
                    password: password(),
                    ..base(format, 3)
                },
            ),
            (
                "m0-pw",
                WriteOptions {
                    password: password(),
                    ..base(format, 0)
                },
            ),
            (
                "m3-hp",
                WriteOptions {
                    password: password(),
                    encrypt_headers: true,
                    ..base(format, 3)
                },
            ),
            (
                "m3-rr",
                WriteOptions {
                    recovery_percent: Some(10),
                    ..base(format, 3)
                },
            ),
            (
                "m0-rr",
                WriteOptions {
                    recovery_percent: Some(30),
                    ..base(format, 0)
                },
            ),
            (
                "m2-comment-lock",
                WriteOptions {
                    comment: Some(b"a comment for the seed corpus".to_vec()),
                    lock: true,
                    ..base(format, 2)
                },
            ),
            (
                "m4-solid-vol-rr",
                WriteOptions {
                    solid: true,
                    volume_size: Some(4_096),
                    // The RAR 4 family writer refuses a recovery record on
                    // a split set (`WriteFeature`), so only RAR 5 has one.
                    recovery_percent: rar5.then_some(5),
                    ..base(format, 4)
                },
            ),
            (
                "m3-solid-hp-rr",
                WriteOptions {
                    solid: true,
                    password: password(),
                    encrypt_headers: true,
                    // Refused beside header encryption in RAR 4 as well.
                    recovery_percent: rar5.then_some(5),
                    ..base(format, 3)
                },
            ),
        ];
        for (tag, options) in variants {
            all.push(write(format!("{short}-{tag}"), options));
        }
        if rar5 {
            all.push(write(
                format!("{short}-m3-blake2"),
                WriteOptions {
                    checksum: ChecksumKind::Blake2sp,
                    ..base(format, 3)
                },
            ));
        }
    }
    all
}

/// The seeds of one archive: `(stem, bytes)`, its first and (for a set)
/// last volume, each intact and damaged.
fn pieces(w: &Written, index: usize) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut picks = vec![(String::new(), &w.volumes[0])];
    if w.volumes.len() > 1 {
        picks.push((
            format!("-last{}", w.volumes.len()),
            w.volumes.last().unwrap(),
        ));
    }
    for (suffix, volume) in picks {
        out.push((format!("{}{suffix}", w.name), volume.clone()));
        let (how, damaged) = damage(volume, index);
        out.push((format!("{}{suffix}-{how}", w.name), damaged));
    }
    out
}

fn damage(volume: &[u8], index: usize) -> (&'static str, Vec<u8>) {
    let mut out = volume.to_vec();
    let n = out.len();
    match index % 4 {
        0 => {
            // Inside the first header behind the signature, whichever
            // format: RAR 5's signature is eight bytes, RAR 4's seven.
            let at = 12.min(n - 1);
            out[at] ^= 0x41;
            ("hdrflip", out)
        }
        1 => {
            out[n / 2] ^= 0x80;
            ("midflip", out)
        }
        2 => {
            let at = n * 2 / 3;
            for b in out.iter_mut().skip(at).take(16) {
                *b = 0;
            }
            ("zero16", out)
        }
        _ => {
            out.truncate(n * 2 / 3);
            ("cut", out)
        }
    }
}

/// A sink that keeps nothing and counts the verdicts.
#[derive(Default)]
struct Count {
    passed: usize,
    failed: usize,
}

impl Sink for Count {
    type Out = std::io::Sink;
    fn open(&mut self, _m: &MemberInfo<'_>) -> Result<Disposition<std::io::Sink>> {
        Ok(Disposition::Write(std::io::sink()))
    }
    fn close(
        &mut self,
        _m: &MemberInfo<'_>,
        _out: Option<std::io::Sink>,
        o: &MemberOutcome,
    ) -> Result<()> {
        match o.checksum_ok {
            Some(false) => self.failed += 1,
            _ => self.passed += 1,
        }
        Ok(())
    }
}

/// Every intact archive of the matrix opens, lists every member and
/// extracts with every checksum passing, so the corpus a fuzzer starts
/// from is inside the grammar.
#[test]
fn every_written_seed_archive_reads_back_whole() {
    let corpus = corpus();
    assert!(corpus.len() >= 70, "{} archives", corpus.len());
    let opts = ReadOptions::default().with_password(Some(Password::from(PASSWORD)));
    for w in &corpus {
        let sources: Vec<Arc<dyn RangeSource>> = w
            .volumes
            .iter()
            .map(|v| Arc::new(v.clone()) as Arc<dyn RangeSource>)
            .collect();
        if sources.len() == 1 {
            let archive = Archive::open(Arc::clone(&sources[0]), &opts)
                .unwrap_or_else(|e| panic!("{}: {e}", w.name));
            assert_eq!(archive.members().len(), members().len(), "{}", w.name);
        }
        let mut sink = Count::default();
        let report = extract(sources, &opts, &mut sink, &mut ())
            .unwrap_or_else(|e| panic!("{}: {e}", w.name));
        assert_eq!(report.checksum_failures, 0, "{}", w.name);
        assert_eq!(sink.failed, 0, "{}", w.name);
        assert_eq!(sink.passed, members().len(), "{}", w.name);
    }
}

fn root() -> PathBuf {
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

/// Writes the corpus into the six seed directories, replacing every `w-*`
/// file there.
#[test]
#[ignore = "writes into the source tree"]
fn emit_seeds() {
    let dirs = [
        "crates/rarkit/fuzz/seeds/f_open_any",
        "crates/rarkit/fuzz/seeds/f_extract_raw",
        "fuzz/seeds/edit_roundtrip",
        "fuzz/seeds/rar5_oracle_reframe",
        "crates/rarkit/fuzz/seeds/rr5_scan",
        "crates/rarkit/fuzz/seeds/legacy_rr_scan",
    ];
    for dir in dirs {
        let dir = root().join(dir);
        std::fs::create_dir_all(&dir).unwrap();
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let stale = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("w-"));
            if stale {
                std::fs::remove_file(path).unwrap();
            }
        }
    }
    let put = |dir: &str, stem: &str, prefix: &[u8], bytes: &[u8]| {
        let mut all = prefix.to_vec();
        all.extend_from_slice(bytes);
        std::fs::write(root().join(dir).join(format!("w-{stem}")), all).unwrap();
    };
    for (index, w) in corpus().iter().enumerate() {
        for (k, (stem, bytes)) in pieces(w, index).into_iter().enumerate() {
            let i = (index + k) as u8;
            let chunk = [0xff, 0x40, 0x07][(index + k) % 3];
            // Odd seed: the target takes the body as it is.
            let budget = [0x06, 0x07, 0x66, 0x67][(index + k) % 4];
            put(dirs[0], &stem, &[chunk, 1, budget], &bytes);
            // Budget: 64 MiB, the high bit (decode ahead) on every other
            // seed, read-through-damage on every fourth.
            let budget = [0x06, 0x86, 0x46, 0xc6][(index + k) % 4];
            let mut prefix = vec![chunk, budget];
            prefix.extend_from_slice(&0u64.to_le_bytes());
            put(dirs[1], &stem, &prefix, &bytes);
            put(dirs[2], &stem, &[i % 5, i, 8], &bytes);
            if w.rar5 && !w.headers_encrypted {
                put(dirs[3], &stem, &[], &bytes);
            }
            if w.recovery {
                put(if w.rar5 { dirs[4] } else { dirs[5] }, &stem, &[0], &bytes);
            }
        }
    }
}
