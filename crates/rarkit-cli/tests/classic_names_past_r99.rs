//! Classic volume names past `.r99` (SPEC-F 3.5.2; the 18 Nov 2026
//! sweep, item 6): the letter moves on, `.r99` then `.s00`, and a set
//! named so is walked whole by `t`, from its first volume and from a
//! later one.
//!
//! Until 19 Nov 2026 the library named volume 102 `.r100` and the walk
//! looked for `.r100` after `.r99`, so a set named as the reference names
//! it, `.s00` to `.s25` at 127 volumes, stopped at its 102nd volume with
//! exit 6.

use std::path::{Path, PathBuf};
use std::process::Command;

use rarkit::{
    FilterPolicy, HostOs, MemberSpec, Payload, Rar4Version, VolumeNaming, WriteFormat, WriteMethod,
    WriteOptions, Writer,
};

#[path = "support/exe_copy.rs"]
mod exe_copy;
use exe_copy::{output_of, rarfast};

fn work(tag: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("classic-names-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// One stored member cut into `volumes` payload pieces of 64 bytes.
fn set(format: WriteFormat, volumes: usize) -> (Vec<Vec<u8>>, Vec<u8>) {
    let data: Vec<u8> = (0..volumes * 64 - 10)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8)
        .collect();
    let mut writer = Writer::new(WriteOptions {
        format,
        method: WriteMethod::Stored,
        volume_size: Some(64),
        volume_naming: if matches!(format, WriteFormat::Rar5) {
            VolumeNaming::Numbered
        } else {
            VolumeNaming::Classic
        },
        filters: FilterPolicy::Off,
        host_os: HostOs::Unix,
        ..WriteOptions::default()
    })
    .expect("options");
    writer
        .add(MemberSpec {
            name: b"member.bin",
            payload: Payload::Bytes(&data),
            mtime: None,
            attributes: 0o644,
            host_os: HostOs::Unix,
            is_directory: false,
        })
        .expect("add");
    let mut out: Vec<Vec<u8>> = Vec::new();
    writer.finish_volumes(&mut out).expect("finish");
    assert_eq!(out.len(), volumes, "the set's volume count");
    (out, data)
}

/// SPEC-F 3.5.2's name for volume `index` of a set named the old way,
/// written out here rather than taken from the library, so the walk is
/// tested against the rule and not against the writer: `.rar`, then for
/// volume `k` from 1 the letter `'r' + (k - 1) / 100` and `(k - 1) % 100`
/// in two digits.
fn classic(index: usize) -> String {
    if index == 0 {
        return "a.rar".to_owned();
    }
    let k = index - 1;
    format!("a.{}{:02}", char::from(b'r' + (k / 100) as u8), k % 100)
}

/// Writes `volumes` under the classic names and tests the set from
/// `start`.
fn test_from(dir: &Path, volumes: &[Vec<u8>], start: &str) -> (Option<i32>, String) {
    for (index, bytes) in volumes.iter().enumerate() {
        std::fs::write(dir.join(classic(index)), bytes).unwrap();
    }
    let out = output_of(Command::new(rarfast()).arg("t").arg(start).current_dir(dir))
        .expect("rarfast runs");
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    (out.status.code(), text)
}

#[test]
fn a_set_of_the_older_container_past_r99_tests_whole() {
    let dir = work("rar4");
    let (volumes, _) = set(WriteFormat::Rar4(Rar4Version::V40), 127);
    for start in ["a.rar", "a.s05"] {
        let (code, text) = test_from(&dir, &volumes, start);
        assert_eq!(code, Some(0), "from {start}:\n{text}");
        assert!(text.contains("All OK"), "from {start}:\n{text}");
    }
    // The writer's names are the rule's.
    for index in 0..volumes.len() {
        assert_eq!(
            rarkit::volume_file_name("a", index as u32, 127, VolumeNaming::Classic),
            classic(index)
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A RAR 5 set named the old way, as the reference joins one: `.s00`
/// after `.r99` where there is no `.r100`.
#[test]
fn a_rar5_set_named_the_old_way_past_r99_tests_whole() {
    let dir = work("rar5");
    let (volumes, _) = set(WriteFormat::Rar5, 110);
    let (code, text) = test_from(&dir, &volumes, "a.rar");
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("All OK"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}
