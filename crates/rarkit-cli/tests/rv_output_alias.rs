//! `rarfast rv` over a recovery volume name that is a LINK.
//!
//! A review of 11 Nov 2026 found `rv` opening each recovery
//! volume by `File::create`, which follows a symbolic link and empties
//! the file a hard link shares: with `arc.part1.rev -> arc.part1.rar`,
//! `rv1 -y arc.part1.rar` wrote parity INTO the first data volume, said
//! `Done` and exited 0. The rule this pins is the tool's own for every
//! file it writes at a name that may be taken (SPEC-CLI 9.4 W8 for
//! extraction, 11.3 E7 for the editing commands): a link at the name is
//! never written through; the name is given a new file of its own, and
//! what the link led to, or the other name of a hard linked file, keeps
//! its bytes. rar 7.23 on macOS replaces a symbolic link at the name the
//! same way (measured 11 Nov 2026), and writes through a hard link into
//! the data volume, then dies of a signal: the hard link half is a
//! choice of ours, as W8 is.
//!
//! The recovery volumes written over an alias must be the bytes a clean
//! run writes, and a run that fails to give a recovery volume its name
//! leaves no file of rarfast's own behind and no input changed.
#![cfg(unix)]

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn rarfast() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rarfast"))
}

/// Seeded bytes that do not compress.
fn noise(seed: u32, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect()
}

fn run(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(rarfast())
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// A fresh directory holding a three-volume set `arc.part1.rar` to
/// `arc.part3.rar`, and the bytes of each volume.
fn a_set(tag: &str) -> (PathBuf, Vec<Vec<u8>>) {
    let dir = std::env::temp_dir().join(format!("rarfast-rv-alias-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("f.bin"), noise(7, 300_000)).unwrap();
    // One time for every set, so every set's volumes, and the recovery
    // volumes made from them, are the same bytes.
    let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    std::fs::File::options()
        .write(true)
        .open(dir.join("f.bin"))
        .unwrap()
        .set_modified(at)
        .unwrap();
    let (code, _, stderr) = run(&dir, &["a", "-idq", "-m0", "-v120k", "arc.rar", "f.bin"]);
    assert_eq!(code, 0, "{stderr}");
    std::fs::remove_file(dir.join("f.bin")).unwrap();
    let volumes: Vec<Vec<u8>> = (1..=3)
        .map(|n| std::fs::read(dir.join(format!("arc.part{n}.rar"))).unwrap())
        .collect();
    assert!(!dir.join("arc.part4.rar").exists());
    (dir, volumes)
}

/// The recovery volumes a clean run of `rv<count>` writes over the set.
fn clean_revs(tag: &str, count: u32) -> Vec<Vec<u8>> {
    let (dir, _) = a_set(&format!("{tag}-clean"));
    let (code, stdout, stderr) = run(&dir, &[&format!("rv{count}"), "-y", "arc.part1.rar"]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    let revs = (1..=count)
        .map(|n| std::fs::read(dir.join(format!("arc.part{n}.rev"))).unwrap())
        .collect();
    std::fs::remove_dir_all(&dir).unwrap();
    revs
}

/// The data volumes still hold the bytes they were written with.
fn volumes_intact(dir: &Path, volumes: &[Vec<u8>]) {
    for (n, bytes) in volumes.iter().enumerate() {
        let name = format!("arc.part{}.rar", n + 1);
        let now = std::fs::read(dir.join(&name)).unwrap();
        assert!(
            now == *bytes,
            "{name} changed: {} bytes, was {}",
            now.len(),
            bytes.len()
        );
    }
}

/// A recovery volume at `name` that is a regular file of its own holding
/// `bytes`.
fn own_file(dir: &Path, name: &str, bytes: &[u8]) {
    let meta = std::fs::symlink_metadata(dir.join(name)).unwrap();
    assert!(meta.file_type().is_file(), "{name} is not a regular file");
    assert_eq!(meta.nlink(), 1, "{name} still shares its file");
    assert!(
        std::fs::read(dir.join(name)).unwrap() == bytes,
        "{name}: not the clean run's bytes"
    );
}

/// No file of rarfast's own naming is left beside the set.
fn nothing_beside(dir: &Path) {
    let left: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".rarfast"))
        .collect();
    assert!(left.is_empty(), "left behind: {left:?}");
}

#[test]
fn a_symbolic_link_to_an_input_volume_is_replaced_not_written_through() {
    let clean = clean_revs("symlink", 1);
    let (dir, volumes) = a_set("symlink");
    std::os::unix::fs::symlink("arc.part1.rar", dir.join("arc.part1.rev")).unwrap();
    let (code, stdout, stderr) = run(&dir, &["rv1", "-mt2", "-y", "arc.part1.rar"]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    volumes_intact(&dir, &volumes);
    own_file(&dir, "arc.part1.rev", &clean[0]);
    nothing_beside(&dir);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_hard_link_to_an_input_volume_is_replaced_not_written_through() {
    let clean = clean_revs("hardlink", 2);
    let (dir, volumes) = a_set("hardlink");
    std::fs::hard_link(dir.join("arc.part2.rar"), dir.join("arc.part2.rev")).unwrap();
    let (code, stdout, stderr) = run(&dir, &["rv2", "-mt2", "-y", "arc.part1.rar"]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    volumes_intact(&dir, &volumes);
    own_file(&dir, "arc.part1.rev", &clean[0]);
    own_file(&dir, "arc.part2.rev", &clean[1]);
    assert_eq!(
        std::fs::metadata(dir.join("arc.part2.rar"))
            .unwrap()
            .nlink(),
        1
    );
    nothing_beside(&dir);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_link_to_an_unrelated_file_leaves_that_file_alone() {
    let clean = clean_revs("unrelated", 2);
    let (dir, volumes) = a_set("unrelated");
    let outside = dir.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("keep.txt"), b"keep me\n").unwrap();
    std::fs::write(outside.join("hard.txt"), b"and me\n").unwrap();
    std::os::unix::fs::symlink("outside/keep.txt", dir.join("arc.part1.rev")).unwrap();
    std::fs::hard_link(outside.join("hard.txt"), dir.join("arc.part2.rev")).unwrap();
    let (code, stdout, stderr) = run(&dir, &["rv2", "-y", "arc.part1.rar"]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    volumes_intact(&dir, &volumes);
    assert!(std::fs::read(outside.join("keep.txt")).unwrap() == b"keep me\n");
    assert!(std::fs::read(outside.join("hard.txt")).unwrap() == b"and me\n");
    own_file(&dir, "arc.part1.rev", &clean[0]);
    own_file(&dir, "arc.part2.rev", &clean[1]);
    // A link that leads to nothing is a taken name too, and is replaced
    // without a file made where it pointed.
    std::fs::remove_file(dir.join("arc.part1.rev")).unwrap();
    std::os::unix::fs::symlink("outside/nothing.txt", dir.join("arc.part1.rev")).unwrap();
    let (code, stdout, stderr) = run(&dir, &["rv2", "-y", "arc.part1.rar"]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(!outside.join("nothing.txt").exists());
    own_file(&dir, "arc.part1.rev", &clean[0]);
    nothing_beside(&dir);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn an_ordinary_rev_file_already_there_is_replaced() {
    let clean = clean_revs("ordinary", 2);
    let (dir, volumes) = a_set("ordinary");
    std::fs::write(dir.join("arc.part1.rev"), b"an older recovery volume\n").unwrap();
    std::fs::write(dir.join("arc.part2.rev"), noise(9, 400_000)).unwrap();
    let (code, stdout, stderr) = run(&dir, &["rv2", "-y", "arc.part1.rar"]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert!(stdout.ends_with("Done\n"), "{stdout}");
    volumes_intact(&dir, &volumes);
    own_file(&dir, "arc.part1.rev", &clean[0]);
    own_file(&dir, "arc.part2.rev", &clean[1]);
    nothing_beside(&dir);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_recovery_volume_that_cannot_take_its_name_fails_the_run_and_leaves_nothing() {
    let (dir, volumes) = a_set("blocked");
    // The second recovery volume's name is a directory that holds a file:
    // nothing can be given that name.
    std::fs::create_dir_all(dir.join("arc.part2.rev")).unwrap();
    std::fs::write(dir.join("arc.part2.rev/inside"), b"inside\n").unwrap();
    std::os::unix::fs::symlink("arc.part1.rar", dir.join("arc.part1.rev")).unwrap();
    let (code, stdout, stderr) = run(&dir, &["rv2", "-y", "arc.part1.rar"]);
    assert_ne!(code, 0, "{stdout}{stderr}");
    assert!(!stdout.contains("Done"), "{stdout}");
    assert!(stderr.contains("Cannot write"), "{stderr}");
    volumes_intact(&dir, &volumes);
    assert!(std::fs::read(dir.join("arc.part2.rev/inside")).unwrap() == b"inside\n");
    nothing_beside(&dir);
    std::fs::remove_dir_all(&dir).unwrap();
}
