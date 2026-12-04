//! The writer's items of the review of 11 Nov 2026, one test or more an
//! item: each was red before its fix and is green after it, or pins what
//! the item was refuted by.
//!
//! One thread each unless a test says otherwise; every archive is a few
//! hundred bytes to a few hundred KiB.

use std::process::Command;
use std::sync::Arc;

use rarkit::{
    Archive, MemberSpec, Password, Payload, RangeSource, Rar4Version, ReadOptions, WriteFormat,
    WriteOptions, Writer,
};

const SECRET: &[u8] = b"TOP_SECRET_COMMENT_XYZ";

fn tool(name: &'static str) -> Option<&'static str> {
    Command::new(name).output().ok().map(|_| name)
}

fn scratch(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("rarkit-wsweep-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn open_with(bytes: Vec<u8>, password: Option<&str>) -> rarkit::Result<Archive> {
    let opts = ReadOptions::default().with_password(password.map(Password::from));
    Archive::open(Arc::new(bytes) as Arc<dyn RangeSource>, &opts)
}

fn write_commented(format: WriteFormat, password: bool, encrypt_headers: bool) -> Vec<u8> {
    let mut writer = Writer::new(WriteOptions {
        format,
        filters: if matches!(format, WriteFormat::Rar4(_)) {
            rarkit::FilterPolicy::Off
        } else {
            rarkit::FilterPolicy::default()
        },
        password: password.then(|| Password::from("secret")),
        encrypt_headers,
        comment: Some(SECRET.to_vec()),
        entropy: rarkit::Entropy::Seeded([5; 32]),
        ..WriteOptions::default()
    })
    .expect("options");
    writer
        .add(MemberSpec {
            name: b"f.txt",
            payload: Payload::Bytes(b"hello world\n"),
            mtime: None,
            attributes: 0o644,
            host_os: rarkit::HostOs::Unix,
            is_directory: false,
        })
        .expect("add");
    let mut out = Vec::new();
    writer.finish_into(&mut out).expect("finish");
    out
}

/// What reference `unrar <command>` prints for `archive`, both streams
/// (it reports a corrupt comment on stderr and may still exit 0), and
/// whether it exited 0.
fn unrar_says(unrar: &str, command: &str, archive: &[u8], tag: &str) -> (String, bool) {
    let dir = scratch(tag);
    let path = dir.join("a.rar");
    std::fs::write(&path, archive).unwrap();
    let out = Command::new(unrar)
        .arg(command)
        .arg("-psecret")
        .arg(&path)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    (
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
        out.status.success(),
    )
}

// ---------------------------------------------------------------------
// 5.1: the archive comment under header encryption
// ---------------------------------------------------------------------

/// Spec G 3.12: under `encrypt_headers` nothing after the archive
/// encryption header is readable without the password, the comment's
/// data included, in both families. It reads back under the password,
/// and reference unrar shows it.
#[test]
fn a_comment_under_header_encryption_is_not_in_clear_and_reads_back() {
    for format in [WriteFormat::Rar5, WriteFormat::Rar4(Rar4Version::V40)] {
        let archive = write_commented(format, true, true);
        assert!(
            !contains(&archive, SECRET),
            "{format:?}: the comment is in clear under header encryption"
        );
        let opened = open_with(archive.clone(), Some("secret")).unwrap();
        assert_eq!(opened.comment(), Some(SECRET), "{format:?}");
        if let Some(unrar) = tool("unrar") {
            let (listed, ok) = unrar_says(unrar, "l", &archive, "hp");
            assert!(
                ok && listed.contains("TOP_SECRET_COMMENT_XYZ"),
                "{format:?}: unrar does not show the comment:\n{listed}"
            );
            assert!(!listed.contains("corrupt"), "{format:?}:\n{listed}");
            let (tested, ok) = unrar_says(unrar, "t", &archive, "hpt");
            assert!(
                ok && !tested.contains("corrupt") && !tested.contains("rror"),
                "{format:?}:\n{tested}"
            );
        }
    }
}

/// The review's section 13 item 8: content-only encryption leaves the
/// comment in clear (spec G 3.12), as reference rar 7.23 does under `-p`.
#[test]
fn a_comment_under_content_encryption_stays_in_clear() {
    for format in [WriteFormat::Rar5, WriteFormat::Rar4(Rar4Version::V40)] {
        let archive = write_commented(format, true, false);
        assert!(contains(&archive, SECRET), "{format:?}");
        let opened = open_with(archive, Some("secret")).unwrap();
        assert_eq!(opened.comment(), Some(SECRET), "{format:?}");
    }
}

/// The read half: reference rar 7.23's `-hp` comment carries its own
/// encryption record and is the text zero padded to whole cipher blocks.
/// It was read as ciphertext, and so was no comment at all. Lengths
/// either side of a block boundary.
#[test]
fn a_reference_comment_under_header_encryption_reads() {
    let Some(rar) = tool("rar") else {
        eprintln!("SKIPPED: no reference rar on PATH");
        return;
    };
    let dir = scratch("refhp");
    std::fs::write(dir.join("f.txt"), b"hello world\n").unwrap();
    for len in [1usize, 15, 16, 17, 22, 40] {
        let text: Vec<u8> = (0..len).map(|i| b'a' + (i % 26) as u8).collect();
        std::fs::write(dir.join("c.txt"), &text).unwrap();
        let path = dir.join(format!("h{len}.rar"));
        let status = Command::new(rar)
            .current_dir(&dir)
            .args(["a", "-idq", "-hpsecret", "-zc.txt"])
            .arg(&path)
            .arg("f.txt")
            .status()
            .unwrap();
        assert!(status.success());
        let bytes = std::fs::read(&path).unwrap();
        assert!(!contains(&bytes, &text) || len < 4, "{len}");
        let opened = open_with(bytes, Some("secret")).unwrap();
        assert_eq!(opened.comment(), Some(&text[..]), "{len}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------
// Volumes kept in memory
// ---------------------------------------------------------------------

struct Kept(Vec<Vec<u8>>);

impl rarkit::VolumeOut for Kept {
    type W = Vec<u8>;

    fn volume(&mut self, _index: u32) -> rarkit::Result<Vec<u8>> {
        if self.0.len() > 64 {
            return Err(rarkit::Error::from(std::io::Error::other("runaway")));
        }
        Ok(Vec::new())
    }

    fn finished(&mut self, _index: u32, volume: Vec<u8>) -> rarkit::Result<()> {
        self.0.push(volume);
        Ok(())
    }
}

// ---------------------------------------------------------------------
// 5.8: the second read of an encrypted member's LAST fragment
// ---------------------------------------------------------------------

/// A seekable source whose last bytes change once it has been read to
/// its end: a file written to while the writer reads it twice.
struct ChangesAtTheEnd {
    data: Vec<u8>,
    at: u64,
    reached_end: bool,
}

impl std::io::Read for ChangesAtTheEnd {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let len = self.data.len() as u64;
        let from = self.at.min(len) as usize;
        let n = buf.len().min(self.data.len() - from);
        buf[..n].copy_from_slice(&self.data[from..from + n]);
        if self.reached_end {
            for (i, b) in buf[..n].iter_mut().enumerate() {
                if from + i + 4 >= self.data.len() {
                    *b ^= 0x5a;
                }
            }
        }
        self.at += n as u64;
        if self.at >= len {
            self.reached_end = true;
        }
        Ok(n)
    }
}

impl std::io::Seek for ChangesAtTheEnd {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.at = match pos {
            std::io::SeekFrom::Start(at) => at,
            std::io::SeekFrom::Current(by) => self.at.checked_add_signed(by).unwrap(),
            std::io::SeekFrom::End(by) => (self.data.len() as u64).checked_add_signed(by).unwrap(),
        };
        Ok(self.at)
    }
}

/// Spec G 3.7.2: a member read twice, its checksum first and its copy
/// second, is checked against its copy, and a second read that gives
/// other bytes is an error, never a wrong checksum. Under encryption the
/// last fragment of a split member went unchecked: the run succeeded and
/// the archive failed its checksum on extraction.
#[test]
fn a_last_encrypted_fragment_that_changes_between_reads_is_refused() {
    let data: Vec<u8> = (0..3000u32).map(|i| (i * 7 + 3) as u8).collect();
    let mut faults = Vec::new();
    // Without a password the check was always made: the control.
    for (format, password) in [
        (WriteFormat::Rar5, true),
        (WriteFormat::Rar4(Rar4Version::V40), true),
        (WriteFormat::Rar5, false),
        (WriteFormat::Rar4(Rar4Version::V40), false),
    ] {
        let mut writer = Writer::new(WriteOptions {
            format,
            method: rarkit::WriteMethod::Stored,
            password: password.then(|| Password::from("secret")),
            entropy: rarkit::Entropy::Seeded([3; 32]),
            volume_size: Some(1024),
            filters: rarkit::FilterPolicy::Off,
            host_os: rarkit::HostOs::Unix,
            ..WriteOptions::default()
        })
        .expect("options");
        let mut source = ChangesAtTheEnd {
            data: data.clone(),
            at: 0,
            reached_end: false,
        };
        writer
            .add(MemberSpec {
                name: b"growing.bin",
                payload: Payload::Seekable {
                    reader: &mut source,
                    size: data.len() as u64,
                    crc32: None,
                },
                mtime: None,
                attributes: 0o644,
                host_os: rarkit::HostOs::Unix,
                is_directory: false,
            })
            .expect("add");
        let mut out = Kept(Vec::new());
        let result = writer.finish_volumes(&mut out);
        let what = format!("{format:?} password={password}");
        assert!(
            source.reached_end,
            "{what}: the source was never read to its end"
        );
        match result {
            Err(e) => {
                if !matches!(
                    e.kind(),
                    rarkit::ErrorKind::Corrupt(rarkit::Corruption::Checksum)
                ) {
                    faults.push(format!("{what}: {e}"));
                }
            }
            Ok(_) => faults.push(format!(
                "{what}: a member whose last fragment changed between its reads was \
                 written into {} volumes without an error",
                out.0.len()
            )),
        }
    }
    assert!(faults.is_empty(), "{}", faults.join("\n"));
}

// ---------------------------------------------------------------------
// 5.10: a write whose helper threads are refused
// ---------------------------------------------------------------------

/// Three stored members of 6 MiB under a password at `workers: Some(4)`:
/// held (the digest beside the copy), from readers (the read-ahead
/// stages) or from readers enciphered ahead on chains.
fn write_wide(members: &[Vec<u8>], readers: bool, chains: bool) -> Vec<u8> {
    let mut writer = Writer::new(WriteOptions {
        format: WriteFormat::Rar5,
        method: rarkit::WriteMethod::Stored,
        password: Some(Password::from("refused")),
        entropy: rarkit::Entropy::Seeded([1; 32]),
        filters: rarkit::FilterPolicy::Off,
        host_os: rarkit::HostOs::Unix,
        workers: Some(4),
        encrypted_read_ahead: chains,
        ..WriteOptions::default()
    })
    .expect("options");
    let names: Vec<Vec<u8>> = (0..members.len())
        .map(|i| format!("m{i}.bin").into_bytes())
        .collect();
    let mut sources: Vec<&[u8]> = members.iter().map(Vec::as_slice).collect();
    for (name, source) in names.iter().zip(sources.iter_mut()) {
        let size = source.len() as u64;
        let payload = if readers {
            Payload::Reader {
                reader: source,
                size,
                crc32: None,
            }
        } else {
            Payload::Bytes(source)
        };
        writer
            .add(MemberSpec {
                name,
                payload,
                mtime: None,
                attributes: 0o644,
                host_os: rarkit::HostOs::Unix,
                is_directory: false,
            })
            .expect("add");
    }
    let mut out = std::io::Cursor::new(Vec::new());
    writer.finish_seek(&mut out).expect("finish");
    out.into_inner()
}

/// SPEC-API 7.2: `workers` is a ceiling and never a demand, so a helper
/// the host will not start is work done on a thread that runs already,
/// never a panic, and the archive is the same bytes. Every count of
/// starts allowed before the refusals begin, so each stage of the
/// read-ahead and each chain meets a refusal with the ones before it
/// running. (`tests/write_refused_threads.rs` refuses them for real.)
#[test]
fn a_write_whose_helpers_are_refused_is_the_same_archive() {
    let members: Vec<Vec<u8>> = (0..3u8)
        .map(|seed| {
            (0..6usize << 20)
                .map(|i| (i as u32).wrapping_mul(2_654_435_761).to_le_bytes()[3] ^ seed)
                .collect()
        })
        .collect();
    for (readers, chains) in [(false, false), (true, false), (true, true)] {
        let want = write_wide(&members, readers, chains);
        let mut refusals = 0;
        for allowed in 0..6 {
            rarkit::probe::allow_spawns(Some(allowed));
            let got = std::panic::catch_unwind(|| write_wide(&members, readers, chains));
            refusals += rarkit::probe::spawns_refused();
            rarkit::probe::allow_spawns(None);
            let got = got.unwrap_or_else(|_| {
                panic!("readers={readers} chains={chains} allowed={allowed}: panicked")
            });
            assert!(
                got == want,
                "readers={readers} chains={chains} allowed={allowed}: other bytes"
            );
        }
        assert!(
            refusals > 0,
            "readers={readers} chains={chains}: no start was refused"
        );
    }
}

// ---------------------------------------------------------------------
// 5.2: an encrypted member's fragment fitted to a FILE budget (refuted)
// ---------------------------------------------------------------------

/// One encrypted member written to volumes of `cap` bytes, held or
/// streamed: the volumes' lengths, or `None` for a refusal.
fn split_lengths(
    format: WriteFormat,
    encrypt_headers: bool,
    cap: u64,
    data: &[u8],
    streamed: bool,
) -> Option<Vec<Vec<u8>>> {
    let mut writer = Writer::new(WriteOptions {
        format,
        method: rarkit::WriteMethod::Stored,
        password: Some(Password::from("secret")),
        encrypt_headers,
        entropy: rarkit::Entropy::Seeded([9; 32]),
        volume_file_size: Some(cap),
        filters: rarkit::FilterPolicy::Off,
        host_os: rarkit::HostOs::Unix,
        ..WriteOptions::default()
    })
    .ok()?;
    let name = vec![b'n'; 170];
    let mut reader = data;
    let payload = if streamed {
        Payload::Reader {
            reader: &mut reader,
            size: data.len() as u64,
            crc32: None,
        }
    } else {
        Payload::Bytes(data)
    };
    writer
        .add(MemberSpec {
            name: &name,
            payload,
            mtime: None,
            attributes: 0o644,
            host_os: rarkit::HostOs::Unix,
            is_directory: false,
        })
        .ok()?;
    let mut out = Kept(Vec::new());
    writer.finish_volumes(&mut out).ok()?;
    Some(out.0)
}

/// The review's 5.2 shape, a 20 byte encrypted member under a 170 byte
/// name, at every FILE cap from 48 bytes below the least that holds it
/// whole up to that one. Refuted: no volume holds no member, no cap is
/// refused once a smaller one was written, and held and streamed
/// payloads cut the same set. (A wider sweep, three name lengths and
/// seven payload lengths, found no fault either.)
#[test]
fn an_encrypted_member_fitted_to_a_file_cap_leaves_no_volume_without_it() {
    let data: Vec<u8> = (0..20u8).collect();
    let mut faults = Vec::new();
    for format in [WriteFormat::Rar5, WriteFormat::Rar4(Rar4Version::V40)] {
        for headers in [false, true] {
            let whole = (200u64..600)
                .find(|&cap| {
                    split_lengths(format, headers, cap, &data, false).is_some_and(|v| v.len() == 1)
                })
                .expect("some cap holds it whole");
            let mut written = false;
            for cap in whole - 48..=whole {
                let what = format!("{format:?} headers={headers} cap={cap}");
                let held = split_lengths(format, headers, cap, &data, false);
                let streamed = split_lengths(format, headers, cap, &data, true);
                if held != streamed {
                    faults.push(format!("{what}: held and streamed differ"));
                }
                match held {
                    None if written => faults.push(format!("{what}: refused after a smaller cap")),
                    None => {}
                    Some(volumes) => {
                        written = true;
                        for (i, volume) in volumes.iter().enumerate() {
                            let members = open_with(volume.clone(), Some("secret"))
                                .map_or(0, |a| a.members().len());
                            if members == 0 {
                                faults.push(format!("{what}: volume {i} holds no member"));
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(faults.is_empty(), "{}", faults.join("\n"));
}
