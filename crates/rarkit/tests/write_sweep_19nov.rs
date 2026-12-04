//! The write side's items of the bug sweep of 19 Nov 2026, and two of
//! 18 Nov's that it found still open.
//!
//! - WRITE-1: an encrypted stored copy read AHEAD with one helper spun
//!   for ever once a member's tail had left a pooled buffer short;
//! - WRITE-2: the reference layout's locator offsets, when a comment
//!   pushes them past the width spec G 3.6.3 reserves;
//! - WRITE-3: a volume cap measured against a member's header WITHOUT its
//!   encryption record or salt, so a volume ran past its cap, and a solid
//!   member already encoded against one volume was moved to the next;
//! - 18 Nov item 3: a reused `Vec<Vec<u8>>` collector and the recovery
//!   volumes built over it;
//! - 18 Nov item 6: classic volume names past `.r99` (SPEC-F 3.5.2).
//!
//! Width and memory: WRITE-1's rows name their own worker count, 0 or
//! one, and need a pool of at least one thread, which every runner has;
//! the rest are serial or stored and read the same on any width.

use std::io::Cursor;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use rarkit::{
    extract, Archive, ChecksumKind, Disposition, Entropy, FilterPolicy, HostOs, Layout, MemberInfo,
    MemberOutcome, MemberSpec, Password, Payload, RangeSource, Rar4Version, ReadOptions, Result,
    RevCount, Sink, VolumeNaming, WriteFormat, WriteMethod, WriteOptions, Writer,
};

const PASSWORD: &str = "sweep of the nineteenth";

fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

/// Words, so a compressed member is really compressed and a solid one
/// really reaches back into the member before it.
fn text(len: usize, seed: u64) -> Vec<u8> {
    const WORDS: [&str; 10] = [
        "alpha ", "beta ", "gamma ", "delta ", "eps ", "zeta ", "eta ", "theta ", "iota ", "kappa ",
    ];
    let mut state = seed | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(WORDS[(state % 10) as usize].as_bytes());
        out.extend_from_slice(format!("{} ", state % 97).as_bytes());
    }
    out.truncate(len);
    out
}

fn spec<'a>(name: &'a [u8], data: &'a [u8]) -> MemberSpec<'a> {
    MemberSpec {
        name,
        payload: Payload::Bytes(data),
        mtime: None,
        attributes: 0o644,
        host_os: HostOs::Unix,
        is_directory: false,
    }
}

/// Every member's bytes, in order, each checked against its checksum.
#[derive(Default)]
struct Collect(Vec<Vec<u8>>);

impl Sink for Collect {
    type Out = Vec<u8>;

    fn open(&mut self, _member: &MemberInfo<'_>) -> Result<Disposition<Vec<u8>>> {
        Ok(Disposition::Write(Vec::new()))
    }

    fn close(
        &mut self,
        member: &MemberInfo<'_>,
        out: Option<Vec<u8>>,
        outcome: &MemberOutcome,
    ) -> Result<()> {
        assert_eq!(
            outcome.checksum_ok,
            Some(true),
            "member {:?} failed its checksum",
            String::from_utf8_lossy(member.name)
        );
        self.0.push(out.unwrap_or_default());
        Ok(())
    }
}

fn sources(volumes: &[Vec<u8>]) -> Vec<Arc<dyn RangeSource>> {
    volumes
        .iter()
        .map(|v| Arc::new(v.clone()) as Arc<dyn RangeSource>)
        .collect()
}

fn read_back(volumes: &[Vec<u8>], password: bool) -> Result<Vec<Vec<u8>>> {
    let mut sink = Collect::default();
    let options = ReadOptions::default().with_password(password.then(|| Password::new(PASSWORD)));
    extract(sources(volumes), &options, &mut sink, &mut ())?;
    Ok(sink.0)
}

// ---- WRITE-1 ----------------------------------------------------------

/// Members long enough to be read ahead (4 MiB and up), each ending a
/// few bytes past a whole number of 2 MiB chunks, so that the cipher cuts
/// its last ciphertext buffer to no bytes, or to one block, and the run
/// pools that buffer for the next member. Five reads a member against
/// four buffers, so every buffer the pool holds is read into.
const AHEAD_TAILS: [usize; 8] = [17, 17, 5, 17, 17, 1, 17, 15];

/// A reader that counts the reads it is asked for.
struct Counted<'d> {
    data: &'d [u8],
    reads: usize,
}

impl std::io::Read for Counted<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads += 1;
        let n = buf.len().min(self.data.len());
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

fn write_ahead(format: WriteFormat, workers: usize, headers: bool) -> Result<Vec<u8>> {
    let data: Vec<Vec<u8>> = AHEAD_TAILS
        .iter()
        .enumerate()
        .map(|(i, tail)| {
            let block = noise(1 << 16, i as u64 + 1);
            let len = (8 << 20) + tail;
            block.iter().copied().cycle().take(len).collect()
        })
        .collect();
    let names: Vec<Vec<u8>> = (0..data.len())
        .map(|i| format!("m{i}.bin").into_bytes())
        .collect();
    let mut readers: Vec<Counted<'_>> =
        data.iter().map(|d| Counted { data: d, reads: 0 }).collect();
    let mut writer = Writer::new(WriteOptions {
        format,
        method: WriteMethod::Stored,
        password: Some(Password::new(PASSWORD)),
        encrypt_headers: headers,
        entropy: Entropy::Seeded([5u8; 32]),
        workers: Some(workers),
        filters: FilterPolicy::Off,
        host_os: HostOs::Unix,
        ..WriteOptions::default()
    })?;
    for ((name, reader), bytes) in names.iter().zip(readers.iter_mut()).zip(&data) {
        writer.add(MemberSpec {
            name,
            payload: Payload::Reader {
                reader,
                size: bytes.len() as u64,
                crc32: None,
            },
            mtime: None,
            attributes: 0o644,
            host_os: HostOs::Unix,
            is_directory: false,
        })?;
    }
    // An output that seeks: the member's header is patched once its
    // bytes have passed, so the copy reads them once, through the
    // read-ahead (an output that does not seek reads a stored member of
    // unstated checksum twice instead, spec G 3.7.2).
    let mut out = Cursor::new(Vec::new());
    writer.finish_seek(&mut out)?;
    let out = out.into_inner();
    // Five reads of whole 2 MiB buffers a member, give or take the
    // sampling's; a member read through a buffer cut to one cipher block
    // takes hundreds of thousands.
    let reads: Vec<usize> = readers.iter().map(|r| r.reads).collect();
    assert!(reads.iter().all(|&n| n <= 64), "reads a member: {reads:?}");
    let back = read_back(std::slice::from_ref(&out), true)?;
    assert!(
        back == data,
        "the members read back are not the ones written"
    );
    Ok(out)
}

/// WRITE-1: with one helper the cipher runs on it and this thread reads;
/// a pooled buffer the cipher had cut short was read into at its cut
/// length, and the copy never ended. Each row runs on a thread of its
/// own and has four minutes, a hundred times what it takes.
#[test]
fn an_encrypted_stored_copy_read_ahead_with_one_helper_ends() {
    let rows = [
        (WriteFormat::Rar5, 1, false),
        (WriteFormat::Rar5, 0, false),
        (WriteFormat::Rar5, 1, true),
        (WriteFormat::Rar4(Rar4Version::V30), 1, false),
    ];
    for (format, workers, headers) in rows {
        let what = format!("{format:?} workers={workers} -hp={headers}");
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(write_ahead(format, workers, headers).map(|out| out.len()));
        });
        match rx.recv_timeout(Duration::from_secs(240)) {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => panic!("{what}: {error}"),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                panic!("{what}: the copy did not end in four minutes")
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => panic!("{what}: the writer panicked"),
        }
    }
}

// ---- WRITE-2 ----------------------------------------------------------

/// Writes the reference layout and checks the locator is not lying: each
/// offset it carries is 0 or the place its block really starts, and the
/// archive opens and tests.
fn reference_with_comment(comment_len: usize, members: &[(&[u8], &[u8])], quick_open: bool) {
    let what = format!("comment {comment_len} bytes, {} members", members.len());
    let comment = text(comment_len, 3);
    let mut writer = Writer::new(WriteOptions {
        method: WriteMethod::Stored,
        layout: Layout::Reference { quick_open },
        recovery_percent: Some(1),
        comment: Some(comment.clone()),
        filters: FilterPolicy::Off,
        host_os: HostOs::Unix,
        ..WriteOptions::default()
    })
    .expect("options");
    for (name, data) in members {
        writer.add(spec(name, data)).expect("add");
    }
    let mut out = Vec::new();
    writer.finish_into(&mut out).expect("finish");

    // The reader's default keeps a comment of at most 1 MiB; this one
    // may be longer, and it is read whole.
    let memory = rarkit::MemoryPolicy {
        max_comment: 4 << 20,
        ..rarkit::MemoryPolicy::default()
    };
    let archive = Archive::open(
        Arc::new(out.clone()) as Arc<dyn RangeSource>,
        &ReadOptions::default().with_memory(memory),
    )
    .unwrap_or_else(|e| panic!("{what}: the archive does not open: {e}"));
    assert_eq!(archive.comment(), Some(&comment[..]), "{what}");
    assert!(archive.has_recovery_record(), "{what}");
    let back =
        read_back(std::slice::from_ref(&out), false).unwrap_or_else(|e| panic!("{what}: {e}"));
    let want: Vec<Vec<u8>> = members.iter().map(|m| m.1.to_vec()).collect();
    assert_eq!(back, want, "{what}");

    // The locator's offsets, read straight off the main header (spec F
    // 3.2.8): each is 0 or the offset from the main header of a block of
    // the type it names.
    let (offsets, main_at) = locator(&out);
    for (kind, offset) in offsets {
        if offset == 0 {
            continue;
        }
        let at = main_at + offset as usize;
        let name = service_name(&out, at)
            .unwrap_or_else(|| panic!("{what}: the {kind} offset {offset} is not a block"));
        assert_eq!(name, kind.as_bytes(), "{what}: the {kind} offset");
    }
}

fn vint(bytes: &[u8], at: &mut usize) -> u64 {
    let mut value = 0u64;
    let mut shift = 0;
    loop {
        let byte = bytes[*at];
        *at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            return value;
        }
    }
}

/// The main header's locator record: `("QO", offset)` and `("RR",
/// offset)` as present, and where the main header starts.
fn locator(archive: &[u8]) -> (Vec<(&'static str, u64)>, usize) {
    let main_at = 8;
    let mut at = main_at + 4;
    let size = vint(archive, &mut at) as usize;
    let end = at + size;
    let _kind = vint(archive, &mut at);
    let flags = vint(archive, &mut at);
    let extra = if flags & 1 != 0 {
        vint(archive, &mut at)
    } else {
        0
    };
    let mut at = end - extra as usize;
    let mut found = Vec::new();
    while at < end {
        let record = vint(archive, &mut at) as usize;
        let next = at + record;
        if vint(archive, &mut at) == 1 {
            let flags = vint(archive, &mut at);
            if flags & 1 != 0 {
                found.push(("QO", vint(archive, &mut at)));
            }
            if flags & 2 != 0 {
                found.push(("RR", vint(archive, &mut at)));
            }
        }
        at = next;
    }
    (found, main_at)
}

/// The name of the service block that starts at `at`, if one does.
fn service_name(archive: &[u8], at: usize) -> Option<Vec<u8>> {
    let mut p = at + 4;
    if p >= archive.len() {
        return None;
    }
    let _size = vint(archive, &mut p);
    if vint(archive, &mut p) != 3 {
        return None;
    }
    let flags = vint(archive, &mut p);
    if flags & 1 != 0 {
        vint(archive, &mut p);
    }
    if flags & 2 != 0 {
        vint(archive, &mut p);
    }
    let _file_flags = vint(archive, &mut p);
    let _unpacked = vint(archive, &mut p);
    let _attributes = vint(archive, &mut p);
    let _compression = vint(archive, &mut p);
    let _host = vint(archive, &mut p);
    let len = vint(archive, &mut p) as usize;
    archive.get(p..p + len).map(<[u8]>::to_vec)
}

/// WRITE-2: a comment longer than the width rule counts on. No member:
/// the reserved width is two bytes and the record's offset needs three.
/// One small member: three bytes reserved, and a comment past 2 MiB.
/// Both wrote the record a byte past where the locator said, and a debug
/// build stopped on the writer's own check.
#[test]
fn a_comment_past_the_reserved_width_leaves_the_locator_true() {
    reference_with_comment(16_400, &[], false);
    reference_with_comment(16_400, &[], true);
    reference_with_comment(16_300, &[], false);
    reference_with_comment((2 << 20) + 100, &[(b"a", b"x")], false);
    reference_with_comment((2 << 20) + 100, &[(b"a", b"x")], true);
    // The control: a comment the width holds, offsets as planned.
    reference_with_comment(100, &[(b"a", b"x")], true);
}

// ---- WRITE-3 ----------------------------------------------------------

/// The formats and header modes WRITE-3 was found in.
fn encrypted_shapes() -> [(WriteFormat, bool); 3] {
    [
        (WriteFormat::Rar5, false),
        (WriteFormat::Rar5, true),
        (WriteFormat::Rar4(Rar4Version::V30), false),
    ]
}

/// WRITE-3 A: under a file cap an encrypted EMPTY member took a header
/// measured without its encryption record and wrote past the cap: 114
/// bytes at a cap of 80. Swept a byte at a time so some boundary leaves
/// room for the short header and not the true one.
#[test]
fn an_encrypted_empty_member_keeps_its_volume_under_the_cap() {
    let first = noise(300, 9);
    let mut over = Vec::new();
    for (format, headers) in encrypted_shapes() {
        for cap in (64..=640).step_by(3) {
            let made = Writer::new(WriteOptions {
                format,
                method: WriteMethod::Stored,
                password: Some(Password::new(PASSWORD)),
                encrypt_headers: headers,
                entropy: Entropy::Seeded([7u8; 32]),
                volume_file_size: Some(cap),
                filters: FilterPolicy::Off,
                host_os: HostOs::Unix,
                ..WriteOptions::default()
            });
            let Ok(mut writer) = made else { continue };
            writer.add(spec(b"first.bin", &first)).expect("add");
            writer.add(spec(b"empty.txt", b"")).expect("add");
            let mut volumes: Vec<Vec<u8>> = Vec::new();
            if writer.finish_volumes(&mut volumes).is_err() {
                // Refused: a cap too small for a header is a refusal, and
                // no volume past the cap is left behind as an answer.
                continue;
            }
            for (i, volume) in volumes.iter().enumerate() {
                if volume.len() as u64 > cap {
                    over.push(format!(
                        "{format:?} -hp={headers} cap {cap}: volume {i} is {}",
                        volume.len()
                    ));
                }
            }
            let back = read_back(&volumes, true)
                .unwrap_or_else(|e| panic!("{format:?} -hp={headers} cap {cap}: {e}"));
            assert_eq!(back, vec![first.clone(), Vec::new()]);
        }
    }
    assert!(
        over.is_empty(),
        "volumes past their cap:\n{}",
        over.join("\n")
    );
}

/// WRITE-3 B: a solid compressed member is encoded against the volume
/// it starts in. Measured without its encryption record it was judged to
/// fit, encoded as a continuation, then moved whole to the next volume
/// and written there as solid: from that volume on its own, a reader has
/// none of the history it needs (unrar 7.23: checksum error, exit 3). A
/// volume that OPENS with a member of its own, not a fragment continued
/// from the volume before, opens with no solid bit (spec G 3.9), and
/// every volume holds to its cap.
///
/// A volume that opens with a continued fragment is not asked about the
/// member after it: a reader given that volume goes back to the first
/// (unrar 7.23, 19 Nov 2026), and what the bit there says is a
/// separate question.
#[test]
fn a_solid_member_starts_its_run_in_the_volume_it_was_encoded_for() {
    const NAMES: [&[u8]; 3] = [b"f0.txt", b"f1.txt", b"f2.txt"];
    let members = [text(2400, 1), text(2400, 2), text(1800, 3)];
    let mut faults = Vec::new();
    let mut tried = 0;
    for (format, headers) in encrypted_shapes() {
        for cap in (700..=1300).step_by(5) {
            let what = format!("{format:?} -hp={headers} cap {cap}");
            let made = Writer::new(WriteOptions {
                format,
                method: WriteMethod::Compressed {
                    level: 3,
                    dictionary: Some(128 << 10),
                },
                solid: true,
                password: Some(Password::new(PASSWORD)),
                encrypt_headers: headers,
                checksum: ChecksumKind::Crc32,
                entropy: Entropy::Seeded([11u8; 32]),
                volume_file_size: Some(cap),
                filters: FilterPolicy::Off,
                host_os: HostOs::Unix,
                workers: Some(1),
                ..WriteOptions::default()
            });
            let Ok(mut writer) = made else { continue };
            for (name, data) in NAMES.iter().zip(&members) {
                writer.add(spec(name, data)).expect("add");
            }
            let mut volumes: Vec<Vec<u8>> = Vec::new();
            if writer.finish_volumes(&mut volumes).is_err() {
                continue;
            }
            tried += 1;
            let back = read_back(&volumes, true).unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(back, members.to_vec(), "{what}");
            for (v, volume) in volumes.iter().enumerate() {
                if volume.len() as u64 > cap {
                    faults.push(format!("{what}: volume {v} is {} bytes", volume.len()));
                }
                if v == 0 {
                    continue;
                }
                let options = ReadOptions::default().with_password(Some(Password::new(PASSWORD)));
                let archive =
                    Archive::open(Arc::new(volume.clone()) as Arc<dyn RangeSource>, &options)
                        .unwrap_or_else(|e| panic!("{what}: volume {v} does not open: {e}"));
                let solid_start = archive
                    .members()
                    .next()
                    .filter(|m| !m.split_before && m.solid)
                    .map(|m| String::from_utf8_lossy(m.name).into_owned());
                if let Some(name) = solid_start {
                    faults.push(format!(
                        "{what}: volume {v} starts {name:?} as a solid continuation"
                    ));
                }
            }
        }
    }
    assert!(tried > 60, "too few caps made a set: {tried}");
    assert!(faults.is_empty(), "{}", faults.join("\n"));
}

// ---- 18 Nov item 3 ----------------------------------------------------

fn set_with_rev(data: &[u8], volumes: &mut Vec<Vec<u8>>, rev: &mut Vec<Vec<u8>>) -> (u32, u32) {
    let mut writer = Writer::new(WriteOptions {
        volume_file_size: Some(8_192),
        host_os: HostOs::Unix,
        ..WriteOptions::default()
    })
    .expect("options");
    writer.add(spec(b"payload.bin", data)).expect("add");
    let (report, rev_report) = writer
        .finish_volumes_with_recovery(
            volumes,
            rev,
            RevCount::Exactly(2),
            &rarkit::rev5::RevOptions {
                memory: rarkit::MemoryPolicy::default(),
            },
        )
        .expect("finish with recovery");
    (report.volumes, rev_report.volumes)
}

/// Item 3 of 18 Nov: the collector a caller reuses for a second set
/// holds that set and its recovery volumes, the same bytes a fresh
/// collector gets, and not the first set's volumes in front of them.
#[test]
fn a_reused_collector_holds_the_new_set_and_its_recovery() {
    let mut volumes: Vec<Vec<u8>> = Vec::new();
    let mut rev: Vec<Vec<u8>> = Vec::new();
    // A first set LONGER than the second, so something of it is left
    // past the second's last volume if the vector is not the set.
    set_with_rev(&noise(60_000, 1), &mut volumes, &mut rev);
    let (count, rev_count) = set_with_rev(&noise(30_000, 2), &mut volumes, &mut rev);

    let mut fresh: Vec<Vec<u8>> = Vec::new();
    let mut fresh_rev: Vec<Vec<u8>> = Vec::new();
    set_with_rev(&noise(30_000, 2), &mut fresh, &mut fresh_rev);
    assert_eq!(volumes.len(), count as usize);
    assert_eq!(rev.len(), rev_count as usize);
    assert!(volumes == fresh, "the reused collector's data volumes");
    assert!(rev == fresh_rev, "the reused collector's recovery volumes");
    assert_eq!(
        read_back(&volumes, false).expect("read"),
        vec![noise(30_000, 2)]
    );
}

// ---- 18 Nov item 6 ----------------------------------------------------

/// Item 6 of 18 Nov: past `.r99` the letter moves on (SPEC-F 3.5.2), to
/// `.z99` for the 901st volume; `.r100` is never written.
#[test]
fn classic_names_move_the_letter_on_past_r99() {
    let name = |index| rarkit::volume_file_name("a", index, 1000, VolumeNaming::Classic);
    assert_eq!(name(0), "a.rar");
    assert_eq!(name(1), "a.r00");
    assert_eq!(name(100), "a.r99");
    assert_eq!(name(101), "a.s00");
    assert_eq!(name(126), "a.s25");
    assert_eq!(name(127), "a.s26");
    assert_eq!(name(201), "a.t00");
    assert_eq!(name(900), "a.z99");
    let mut seen = std::collections::HashSet::new();
    for index in 0..=900 {
        assert!(seen.insert(name(index)), "{} named twice", name(index));
    }
    // The numbered form is untouched.
    assert_eq!(
        rarkit::volume_file_name("a", 101, 127, VolumeNaming::Numbered),
        "a.part102.rar"
    );
}

/// WRITE-3 B's second half: a short member under a cipher whose padded
/// last fragment does not fit beside its header was cut by the PADDED
/// overshoot, which left less than a cipher block of room where a whole
/// block fitted, and the walk moved the member, already encoded as a
/// solid continuation, to the next volume (a debug build stops on the
/// walk's own check). Swept a byte at a time over the caps where the
/// short member is the one that meets the volume's end.
#[test]
fn a_short_solid_member_under_a_cipher_is_cut_where_a_block_fits() {
    const NAMES: [&[u8]; 3] = [b"f0.txt", b"f1.txt", b"f2.txt"];
    let members = [text(700, 4), text(60, 5), text(700, 6)];
    let mut faults = Vec::new();
    for (format, headers) in encrypted_shapes() {
        for cap in 440..=640 {
            let what = format!("{format:?} -hp={headers} cap {cap}");
            let made = Writer::new(WriteOptions {
                format,
                method: WriteMethod::Compressed {
                    level: 3,
                    dictionary: Some(128 << 10),
                },
                solid: true,
                password: Some(Password::new(PASSWORD)),
                encrypt_headers: headers,
                entropy: Entropy::Seeded([13u8; 32]),
                volume_file_size: Some(cap),
                filters: FilterPolicy::Off,
                host_os: HostOs::Unix,
                workers: Some(1),
                ..WriteOptions::default()
            });
            let Ok(mut writer) = made else { continue };
            for (name, data) in NAMES.iter().zip(&members) {
                writer.add(spec(name, data)).expect("add");
            }
            let mut volumes: Vec<Vec<u8>> = Vec::new();
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                writer.finish_volumes(&mut volumes)
            }));
            match outcome {
                Err(_) => faults.push(format!("{what}: the writer stopped on its own check")),
                Ok(Err(_)) => continue,
                Ok(Ok(_)) => {
                    let back = read_back(&volumes, true).unwrap_or_else(|e| panic!("{what}: {e}"));
                    assert_eq!(back, members.to_vec(), "{what}");
                    for (v, volume) in volumes.iter().enumerate().skip(1) {
                        let options =
                            ReadOptions::default().with_password(Some(Password::new(PASSWORD)));
                        let archive = Archive::open(
                            Arc::new(volume.clone()) as Arc<dyn RangeSource>,
                            &options,
                        )
                        .unwrap_or_else(|e| panic!("{what}: volume {v}: {e}"));
                        let solid_start = archive
                            .members()
                            .next()
                            .is_some_and(|m| !m.split_before && m.solid);
                        if solid_start {
                            faults.push(format!("{what}: volume {v} opens with a solid member"));
                        }
                    }
                }
            }
        }
    }
    assert!(faults.is_empty(), "{}", faults.join("\n"));
}
