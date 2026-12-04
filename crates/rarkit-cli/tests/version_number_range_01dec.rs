//! Spec F 3.2.6.4 V9 through the command line: a RAR 5 version record
//! whose number is 2^32 - 1 or more no longer refuses the archive.
//! Before 1 Dec 2026 `rarfast t` exited 3 on the 9 Nov sweep's
//! `ver_max.rar`, which reference unrar 7.23 tests "All OK".
//!
//! The arms are the numbers just below, at and above 2^32 - 1, the
//! largest value a vint carries, and a twelve byte vint, each in the
//! archive `crates/rarkit/tests/support/verrecord.rs` builds (three stored
//! members, the first carrying the record); and the sweep's archive.
//! Each is run through `l`, `t`, `x` and `x -ver`, and the answers are
//! the spec's table (`vectors-F/version-number-range/`). Where reference
//! `unrar` is on PATH it is run on the same arms and must give the same
//! names and exit codes.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[path = "support/exe_copy.rs"]
mod exe_copy;
use exe_copy::{output_of, rarfast};

#[path = "../../rarkit/tests/support/verrecord.rs"]
mod verrecord;
use verrecord::{archive, vint, vint_in};

/// One arm: its label, its bytes, and the version the first member has.
fn arms() -> Vec<(&'static str, Vec<u8>, Option<u32>)> {
    let p = |n: u32| 1u128 << n;
    vec![
        (
            "2^32-2",
            archive(Some(&vint(p(32) - 2))),
            Some(u32::MAX - 1),
        ),
        ("2^32-1", archive(Some(&vint(p(32) - 1))), Some(u32::MAX)),
        ("2^32", archive(Some(&vint(p(32)))), None),
        ("2^32+5", archive(Some(&vint(p(32) + 5))), Some(5)),
        ("2^64-1", archive(Some(&vint(p(64) - 1))), Some(u32::MAX)),
        (
            "2^32-1-in-12-bytes",
            archive(Some(&vint_in(p(32) - 1, 12))),
            None,
        ),
    ]
}

struct Ran {
    code: Option<i32>,
    stdout: String,
}

fn run(exe: &Path, dir: &Path, args: &[&str]) -> Ran {
    let out = output_of(
        Command::new(exe)
            .args(args)
            .current_dir(dir)
            .stdin(Stdio::null()),
    )
    .expect("the command runs");
    Ran {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
    }
}

/// The names a technical listing (`lt`) or a plain listing (`l`) shows.
fn listed(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("Name: "))
        .map(str::to_owned)
        .collect()
}

/// The names `t` reports `OK`.
fn tested(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|line| line.strip_prefix("Testing "))
        .filter(|rest| rest.trim_end().ends_with("OK"))
        .filter_map(|rest| rest.split_whitespace().next())
        .map(str::to_owned)
        .collect()
}

/// The files in `dir`, sorted, as `name=contents`.
fn written(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            let text = std::fs::read_to_string(&path).unwrap();
            format!("{name}={}", text.trim_end())
        })
        .collect();
    out.sort();
    out
}

/// What one tool says of one archive: `lt`'s names, `t`'s exit and
/// tested names, and what `x` and `x -ver` write, with their exits.
#[derive(Debug, PartialEq)]
struct Answer {
    lt: (Option<i32>, Vec<String>),
    l_has_first: bool,
    t: (Option<i32>, Vec<String>),
    x: (Option<i32>, Vec<String>),
    x_ver: (Option<i32>, Vec<String>),
}

fn answer(exe: &Path, work: &Path, set: &Path, first: &str) -> Answer {
    let set = set.to_str().unwrap();
    let lt = run(exe, work, &["lt", "-idc", set]);
    let l = run(exe, work, &["l", "-idc", set]);
    let t = run(exe, work, &["t", "-idc", "-mt1", set]);
    let extracted = |switches: &[&str]| {
        let room = work.join("room");
        let _ = std::fs::remove_dir_all(&room);
        std::fs::create_dir_all(&room).unwrap();
        let mut args = vec!["x", "-idq", "-o+"];
        args.extend_from_slice(switches);
        args.push(set);
        let ran = run(exe, &room, &args);
        (ran.code, written(&room))
    };
    let x = extracted(&["-mt1"]);
    let x_ver = extracted(&["-ver", "-mt4"]);
    Answer {
        lt: (lt.code, listed(&lt.stdout)),
        l_has_first: l.code == Some(0) && l.stdout.lines().any(|line| line.ends_with(first)),
        t: (t.code, tested(&t.stdout)),
        x,
        x_ver,
    }
}

/// The answer the spec's table gives for an archive whose first member
/// is version `version` (`None`: a current file).
fn expected(version: Option<u32>, contents: &[(&str, &str)]) -> Answer {
    let first = match version {
        Some(n) => format!("{};{n}", contents[0].0),
        None => contents[0].0.to_owned(),
    };
    let mut names: Vec<String> = contents.iter().map(|(n, _)| (*n).to_owned()).collect();
    names[0] = first.clone();
    let current: Vec<String> = if version.is_some() {
        names[1..].to_vec()
    } else {
        names.clone()
    };
    let files = |names: &[String]| {
        let mut out: Vec<String> = names
            .iter()
            .zip(contents.iter().rev().take(names.len()).rev())
            .map(|(name, (_, text))| format!("{name}={text}"))
            .collect();
        out.sort();
        out
    };
    Answer {
        lt: (Some(0), names.clone()),
        l_has_first: true,
        t: (Some(0), current.clone()),
        x: (Some(0), files(&current)),
        x_ver: (Some(0), files(&names)),
    }
}

fn work(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rarfast-v9-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn reference() -> Option<PathBuf> {
    let ran = Command::new("unrar").arg("-iver").output().ok()?;
    ran.status.success().then(|| PathBuf::from("unrar"))
}

const CONTENTS: [(&str, &str); 3] = [("a.txt", "alpha"), ("b.txt", "bravo"), ("c.txt", "charlie")];

#[test]
fn numbers_around_2_pow_32_list_test_and_extract_as_the_table_says() {
    let dir = work("arms");
    let unrar = reference();
    for (label, bytes, version) in arms() {
        let set = dir.join(format!("{}.rar", label.replace('^', "p")));
        std::fs::write(&set, &bytes).unwrap();
        let want = expected(version, &CONTENTS);
        let first = want.lt.1[0].clone();
        let ours = answer(&rarfast(), &dir, &set, &first);
        assert_eq!(ours, want, "{label}: rarfast");
        if let Some(unrar) = &unrar {
            assert_eq!(answer(unrar, &dir, &set, &first), want, "{label}: unrar");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The sweep's archive: `a.txt` is version 4294967295, `b.txt` current.
#[test]
fn the_sweeps_ver_max_archive_is_read_not_refused() {
    let dir = work("ver-max");
    let set = PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/bug-sweep-09nov/container/t3/ver_max.rar"
    ));
    // Both members hold six bytes; what they hold is the archive's.
    let room = dir.join("peek");
    std::fs::create_dir_all(&room).unwrap();
    let ran = run(
        &rarfast(),
        &room,
        &["x", "-idq", "-ver", "-mt1", set.to_str().unwrap()],
    );
    assert_eq!(ran.code, Some(0));
    let read = |name: &str| {
        std::fs::read_to_string(room.join(name))
            .unwrap()
            .trim_end()
            .to_owned()
    };
    let (a, b) = (read("a.txt;4294967295"), read("b.txt"));
    let contents = [("a.txt", a.as_str()), ("b.txt", b.as_str())];
    let want = expected(Some(u32::MAX), &contents);
    let ours = answer(&rarfast(), &dir, &set, "a.txt;4294967295");
    assert_eq!(ours, want, "rarfast");
    if let Some(unrar) = reference() {
        assert_eq!(
            answer(&unrar, &dir, &set, "a.txt;4294967295"),
            want,
            "unrar"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
