//! `x -kb` over an archive cut inside a member: what is kept no longer
//! depends on `-mt` (the 1.0.0 known issue, fixed 1 Dec 2026).
//!
//! Spec F 3.7.7 B2: a source that ends inside a CLEAR member delivers
//! every byte it gave, to the byte it ended at, the same whatever the
//! means; B6 and SPEC-API 0 item 18: with `-kb` the reference keeps that
//! part, a true prefix, and without it no file is left. Before the fix
//! the serial read's overlapped write dropped the buffer it was filling
//! when the member ended, so `-mt1` kept every byte and `-mt2` and up
//! kept fewer, by up to the read-ahead.
//!
//! Measured on 1 Dec 2026 with unrar 7.23 (macOS arm64) over an archive
//! `rar a -m0` wrote, cut 24,000,099 bytes into a 60,000,000 byte member:
//! exit 3, `Unexpected end of archive`, `m1.txt - checksum error`; with
//! `-kb` the member's file is those 24,000,099 bytes, without it no file.
//! Here the archive is written by the library and cut the same way, and
//! where `unrar` is on PATH it is run beside rarfast on the same bytes.
//!
//! A COMPRESSED member cut short keeps a true prefix; how much is not
//! fixed by the specification (SPEC-API 8.4.1 (f)) and is not pinned.

use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use rarkit::{
    Archive, HostOs, MemberSpec, Payload, RangeSource, ReadOptions, WriteFormat, WriteMethod,
    WriteOptions, Writer,
};

fn rarfast() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rarfast"))
}

fn text(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(len + 16);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(format!("w{} ", x % 5000).as_bytes());
    }
    out.truncate(len);
    out
}

const NAMES: [&str; 3] = ["m0.txt", "m1.txt", "m2.txt"];

fn bodies() -> [Vec<u8>; 3] {
    [text(1, 200_000), text(2, 12_000_000), text(3, 300_000)]
}

fn archive(method: WriteMethod) -> Vec<u8> {
    let mut writer = Writer::new(WriteOptions {
        format: WriteFormat::Rar5,
        method,
        host_os: HostOs::Unix,
        ..WriteOptions::default()
    })
    .expect("options");
    let bodies = bodies();
    for (name, body) in NAMES.iter().zip(&bodies) {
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
    let mut out = Cursor::new(Vec::new());
    writer.finish_seek(&mut out).expect("finish");
    out.into_inner()
}

/// `bytes` cut `into` bytes into `m1.txt`'s data.
fn cut(bytes: &[u8], into: u64) -> Vec<u8> {
    let src: Arc<dyn RangeSource> = Arc::new(bytes.to_vec());
    let opened = Archive::open(src, &ReadOptions::default()).expect("open");
    let data = opened
        .members()
        .find(|m| m.name == b"m1.txt")
        .expect("m1.txt")
        .data
        .clone();
    assert!(into < data.end - data.start);
    bytes[..(data.start + into) as usize].to_vec()
}

struct Ran {
    code: Option<i32>,
    stderr: String,
    /// The files left, by name, with their bytes.
    left: Vec<(String, Vec<u8>)>,
}

fn x(exe: &Path, set: &Path, room: &Path, switches: &[&str]) -> Ran {
    let _ = std::fs::remove_dir_all(room);
    std::fs::create_dir_all(room).unwrap();
    let out = Command::new(exe)
        .arg("x")
        .arg("-idq")
        .arg("-o+")
        .args(switches)
        .arg(set)
        .current_dir(room)
        .output()
        .expect("runs");
    let mut left: Vec<(String, Vec<u8>)> = std::fs::read_dir(room)
        .unwrap()
        .map(|e| {
            let path = e.unwrap().path();
            (
                path.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read(&path).unwrap(),
            )
        })
        .collect();
    left.sort();
    Ran {
        code: out.status.code(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        left,
    }
}

fn work(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rarfast-kb01dec-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn unrar() -> Option<PathBuf> {
    let ran = Command::new("unrar").arg("-iver").output().ok()?;
    ran.status.success().then(|| PathBuf::from("unrar"))
}

/// A clear stored member cut short: `-kb` keeps every byte the archive
/// holds of it, at every `-mt`, as unrar does; without `-kb` no file.
#[test]
fn kb_keeps_every_byte_of_a_cut_stored_member_at_every_width() {
    let dir = work("stored");
    let held = 5_123_457u64;
    let set = dir.join("cut.rar");
    std::fs::write(&set, cut(&archive(WriteMethod::Stored), held)).unwrap();
    let bodies = bodies();
    let mut exes = vec![("rarfast", rarfast())];
    if let Some(unrar) = unrar() {
        exes.push(("unrar", unrar));
    }
    for (who, exe) in &exes {
        let mts: &[&str] = if *who == "unrar" {
            &["-mt1"]
        } else {
            &["-mt1", "-mt2", "-mt4", "-mt8"]
        };
        for mt in mts {
            let room = dir.join("room");
            let kept = x(exe, &set, &room, &["-kb", mt]);
            assert_eq!(kept.code, Some(3), "{who} {mt} -kb: {}", kept.stderr);
            assert!(
                kept.stderr.contains("m1.txt") && kept.stderr.contains("checksum error"),
                "{who} {mt} -kb: {}",
                kept.stderr
            );
            let names: Vec<&str> = kept.left.iter().map(|(n, _)| n.as_str()).collect();
            assert_eq!(names, ["m0.txt", "m1.txt"], "{who} {mt} -kb");
            assert_eq!(kept.left[0].1, bodies[0], "{who} {mt} -kb: m0.txt");
            let part = &kept.left[1].1;
            assert_eq!(
                part.len() as u64,
                held,
                "{who} {mt} -kb: m1.txt keeps {} of the {held} bytes the archive holds",
                part.len()
            );
            assert!(
                part[..] == bodies[1][..part.len()],
                "{who} {mt} -kb: a true prefix"
            );

            let plain = x(exe, &set, &room, &[mt]);
            assert_eq!(plain.code, Some(3), "{who} {mt}: {}", plain.stderr);
            let names: Vec<&str> = plain.left.iter().map(|(n, _)| n.as_str()).collect();
            assert_eq!(names, ["m0.txt"], "{who} {mt}: no file for the cut member");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A compressed member cut short: `-kb` keeps a true prefix at every
/// `-mt`, whose length is not pinned (SPEC-API 8.4.1 (f)).
#[test]
fn kb_keeps_a_true_prefix_of_a_cut_compressed_member() {
    let dir = work("m3");
    let bytes = archive(WriteMethod::Compressed {
        level: 3,
        dictionary: Some(1 << 22),
    });
    let src: Arc<dyn RangeSource> = Arc::new(bytes.clone());
    let opened = Archive::open(src, &ReadOptions::default()).expect("open");
    let data = opened
        .members()
        .find(|m| m.name == b"m1.txt")
        .unwrap()
        .data
        .clone();
    let set = dir.join("cut.rar");
    std::fs::write(&set, cut(&bytes, (data.end - data.start) * 3 / 5 + 3)).unwrap();
    let bodies = bodies();
    for mt in ["-mt1", "-mt2", "-mt8"] {
        let kept = x(&rarfast(), &set, &dir.join("room"), &["-kb", mt]);
        assert_eq!(kept.code, Some(3), "{mt}: {}", kept.stderr);
        let part = &kept
            .left
            .iter()
            .find(|(n, _)| n == "m1.txt")
            .expect("m1.txt kept")
            .1;
        assert!(
            part.len() < bodies[1].len() && part[..] == bodies[1][..part.len()],
            "{mt}: {} bytes, not a true prefix",
            part.len()
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
