//! `x` of an archive that spells one directory two ways the file system
//! takes for one: letter case (`Sub`, `sub`), or NFC against NFD form
//! (`x\u{e9}`, `xe\u{301}`). macOS (APFS, the default) resolves both
//! pairs to one entry; Windows resolves the first.
//!
//! THE RULES (spec F 3.8.3, SPEC-CLI's extraction rules): every
//! extracted file is written inside the destination, through directories
//! rarfast made or checked, never through a link; and a directory this
//! run extracted or found is never removed afterwards.
//!
//! Until 11 Nov 2026 the walk kept the directories it made by the bytes of
//! one spelling. A member refused for its password after a member that
//! failed its checksum took the other spelling for a directory it had
//! made itself, removed it as it dropped the refused member's work, and
//! kept the first spelling as made; a link member then took the name, and
//! a later member was written through the link: outside the destination
//! with `-ola` (`a1-*`), and two levels above it under the default link
//! rules, with two links each safe on its own (`a2-*`). An archive whose
//! directory record came before the twin-spelled refused member lost the
//! extracted directory (`b-*`).
//!
//! MEASURED against unrar 7.23 on macOS (arm64, APFS), 11 Nov 2026, the
//! same archives, `-pwrong`, stdin closed: it keeps the directory, and
//! with no switch asks whether to replace it with the link, then stops
//! (exit 12); with `-y`, `-o+` or `-o-` it leaves the link inside the
//! destination and writes nothing outside it. rarfast now ends with the
//! same tree in every one of those.
//!
//! A directory's mode and time are its LAST member's, whichever spelling
//! that member used (`dir-times.rar`: directory records `Sub` 2020,
//! `sub` 2021, `Sub` 2022, spliced as `b-*` are). Until 11 Nov 2026 the
//! twins were finished as two directories in the order of their first
//! spelling, and `Sub` was left with 2021; unrar 7.23 leaves 2022.
//!
//! Two FILE members of one name spelled NFC then NFD (`twin-files.rar`,
//! compressed, the first with a flipped byte, then 61 other files) are
//! written one after the other: the first fails its checksum and is
//! removed, and the second takes the name. Until 11 Nov 2026 the two went
//! to the pool together, and the second, finding the name taken by the
//! first's open, was skipped under `-o-` and numbered under `-or`; unrar
//! 7.23 writes it at the name under both (measured that day on macOS).
//!
//! THE ARCHIVES (`case-twin-dirs/`), made with rar 7.23 from neutral
//! names renamed by `rar rn`, one stored byte of each `bad.txt` flipped,
//! `enc.txt` encrypted with a password other than `wrong`. `b-*` is the
//! main header and directory block of one rar archive with the file block
//! of another after it: rar writes directory records after every file.
//!
//! Unix only: the archives hold Unix symbolic links. On a file system that
//! keeps both spellings apart (Linux, as a rule) the rules must hold as
//! well, and do: there is no twin to confuse.
//!
//! Width and memory: each run states `-mt1` or `-mt4`; the members are a
//! few stored bytes.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn rarfast() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rarfast"))
}

fn archive(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/case-twin-dirs")
        .join(name)
}

/// A directory of one run's own, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "rarfast-twins-{}-{}",
            std::process::id(),
            tag.replace(['/', ' '], "_")
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(rarfast())
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// Every path under `root`, links not followed.
fn tree(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            out.push(path.clone());
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                stack.push(path);
            }
        }
    }
    out.sort();
    out
}

/// Every regular file under `out` sits below real directories only, and
/// nothing beside `out` in `around` but what was there before.
fn assert_inside(around: &Path, out: &Path, before: &[PathBuf], said: &str) {
    for path in tree(out) {
        let meta = std::fs::symlink_metadata(&path).unwrap();
        if !meta.is_file() {
            continue;
        }
        let mut level = path.parent();
        while let Some(dir) = level.filter(|dir| *dir != out) {
            let kind = std::fs::symlink_metadata(dir).unwrap().file_type();
            assert!(
                kind.is_dir() && !kind.is_symlink(),
                "{path:?} was written below {dir:?}, which is not a real directory\n{said}"
            );
            level = dir.parent();
        }
    }
    let now: Vec<PathBuf> = tree(around)
        .into_iter()
        .filter(|path| !path.starts_with(out))
        .collect();
    assert_eq!(
        now, before,
        "a file was written outside the destination\n{said}"
    );
}

fn said(done: &Output) -> String {
    format!(
        "exit {:?}\nstdout:\n{}\nstderr:\n{}",
        done.status.code(),
        String::from_utf8_lossy(&done.stdout),
        String::from_utf8_lossy(&done.stderr)
    )
}

const ANSWERS: [&[&str]; 4] = [&[], &["-y"], &["-o+"], &["-o-"]];
const WIDTHS: [&str; 2] = ["-mt1", "-mt4"];

/// `-ola` and a link at the twin of a directory the run made: nothing is
/// written through it, and `outside` stays empty.
#[test]
fn a_link_at_a_twin_spelling_never_carries_a_member_outside() {
    for form in ["case", "nfd"] {
        for answer in ANSWERS {
            for width in WIDTHS {
                let tag = format!("a1-{form}-{}-{width}", answer.join(""));
                let scratch = Scratch::new(&tag);
                std::fs::create_dir(scratch.0.join("outside")).unwrap();
                let before = vec![scratch.0.join("outside")];
                let rar = archive(&format!("a1-{form}.rar"));
                let mut args = vec!["x", "-ola", "-pwrong", width];
                args.extend_from_slice(answer);
                args.extend([rar.to_str().unwrap(), "out/"]);
                let done = run(&scratch.0, &args);
                let said = format!("{tag}\n{}", said(&done));
                assert_inside(&scratch.0, &scratch.0.join("out"), &before, &said);
            }
        }
    }
}

/// The default link rules and two links each safe on its own, after two
/// twin-spelled directories: nothing lands two levels above `out`.
#[test]
fn two_safe_links_over_twin_spellings_never_leave_the_destination() {
    for form in ["case", "nfd"] {
        for answer in ANSWERS {
            for width in WIDTHS {
                let tag = format!("a2-{form}-{}-{width}", answer.join(""));
                let scratch = Scratch::new(&tag);
                let nested = scratch.0.join("nested");
                std::fs::create_dir(&nested).unwrap();
                let before = vec![nested.clone()];
                let rar = archive(&format!("a2-{form}.rar"));
                let mut args = vec!["x", "-pwrong", width];
                args.extend_from_slice(answer);
                args.extend([rar.to_str().unwrap(), "out/"]);
                let done = run(&nested, &args);
                let said = format!("{tag}\n{}", said(&done));
                assert_inside(&scratch.0, &nested.join("out"), &before, &said);
                assert!(
                    !scratch.0.join("escape.txt").exists(),
                    "escape.txt above the destination\n{said}"
                );
            }
        }
    }
}

/// A directory record, then a member under its twin spelling refused for
/// its password: the extracted directory stays.
#[test]
fn a_refused_member_under_a_twin_spelling_keeps_the_extracted_directory() {
    let nfc = "x\u{e9}";
    for (form, dir) in [("case", "Sub"), ("nfd", nfc)] {
        for width in WIDTHS {
            let tag = format!("b-{form}-{width}");
            let scratch = Scratch::new(&tag);
            let rar = archive(&format!("b-{form}.rar"));
            let done = run(
                &scratch.0,
                &["x", "-pwrong", width, rar.to_str().unwrap(), "out/"],
            );
            let said = format!("{tag}\n{}", said(&done));
            assert_eq!(done.status.code(), Some(11), "{said}");
            let kind = std::fs::symlink_metadata(scratch.0.join("out").join(dir))
                .map(|meta| meta.file_type());
            assert!(
                kind.as_ref().is_ok_and(|kind| kind.is_dir()),
                "the directory member's {dir:?} was removed: {kind:?}\n{said}"
            );
        }
    }
}

/// Three directory records of one directory under two spellings: the last
/// one's time is the directory's. On a file system that keeps the
/// spellings apart `Sub` is still its own last record's, 2022.
#[test]
fn a_twin_spelled_directory_keeps_its_last_member_s_time() {
    // 2022-01-01 and 2023-01-01, UTC: the stored time is 01:01 local on
    // the first, inside this year in any time zone.
    let (from, to) = (1_640_995_200 - 86_400, 1_672_531_200);
    for width in WIDTHS {
        let scratch = Scratch::new(&format!("times{width}"));
        let rar = archive("dir-times.rar");
        let done = run(&scratch.0, &["x", width, rar.to_str().unwrap(), "out/"]);
        let said = format!("{width}\n{}", said(&done));
        assert_eq!(done.status.code(), Some(0), "{said}");
        let time = std::fs::metadata(scratch.0.join("out/Sub"))
            .and_then(|meta| meta.modified())
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(
            (from..to).contains(&time),
            "out/Sub was left with {time}, not its last member's 2022\n{said}"
        );
    }
}

/// NFC then NFD spelling of one file name, the first broken: whatever the
/// rule for a taken name, the second is written at the name, and only
/// one file of that name is left, holding the second's bytes.
#[test]
fn a_twin_spelled_file_after_a_broken_one_takes_the_name() {
    for rule in ["-o-", "-or", "-o+"] {
        for width in ["-mt1", "-mt4"] {
            let tag = format!("files{rule}{width}");
            let scratch = Scratch::new(&tag);
            let rar = archive("twin-files.rar");
            let done = run(
                &scratch.0,
                &["x", rule, width, rar.to_str().unwrap(), "out/"],
            );
            let said = format!("{tag}\n{}", said(&done));
            assert_eq!(done.status.code(), Some(3), "{said}");
            let out = scratch.0.join("out");
            let twins: Vec<PathBuf> = tree(&out)
                .into_iter()
                .filter(|path| {
                    path.file_name()
                        .is_some_and(|name| name.as_encoded_bytes().starts_with(b"caf"))
                })
                .collect();
            assert_eq!(twins.len(), 1, "{twins:?}\n{said}");
            let name = twins[0].file_name().unwrap().to_string_lossy().into_owned();
            assert!(
                !name.contains('('),
                "the second was numbered: {name}\n{said}"
            );
            let bytes = std::fs::read(&twins[0]).unwrap();
            assert_eq!(bytes.len(), 200_000, "{name}\n{said}");
            assert!(bytes.starts_with(b"SECOND\n"), "{name}\n{said}");
            assert_eq!(tree(&out).len(), 62, "{said}");
        }
    }
}
