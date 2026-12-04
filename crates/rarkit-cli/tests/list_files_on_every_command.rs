//! List files (`@<list>`, `-n@<list>`, `-x@<list>`) on the commands that
//! write and delete, read by the same rule as on the read commands.
//!
//! Two findings of the 1 Dec 2026 release review, both measured that day
//! against rar 7.23 on macOS arm64 (stdout, stderr, the exit code, the
//! files left and the members written):
//!
//! - **A list that holds no name selects nothing.** SPEC-CLI 15.2 gives
//!   the implicit `*` to an OMITTED file argument only. `rar a`, `m` and
//!   `u` with an empty list, a list of line ends only or of a remark only
//!   answer `WARNING: No files`, exit 10, write no archive and leave every
//!   file. rarfast took such a list as no argument, and `m` archived and
//!   DELETED every file in the directory, exit 0.
//! - **One list decoder for every command.** A UTF-8 byte order mark, a
//!   UTF-16 list, a quoted name, a trailing `// remark`, carriage return
//!   line ends and a leading space are read by the decoder's rule
//!   (`unrar::args::read_mask_list`, `tests/list_file_reading.rs` and
//!   `tests/unrar_followup_sweep.rs` hold its tables). The creator and
//!   the editors had a reader of their own that trimmed each line and
//!   kept the rest, so `-x@` with a marked list let `m '*.txt'` archive
//!   and remove the protected file and `d '*.txt'` delete the protected
//!   member, exit 0.
//!
//! And `u` with no file argument takes the same `*` as `a` (SPEC-CLI 15.2
//! RULE, 9 Nov 2026; measured again 1 Dec: `rar u -m0 arc` with no
//! archive there archives the directory, exit 0, where rarfast said `No
//! files`, exit 10).
//!
//! Every row runs rarfast under both of its names. Set
//! `RARKIT_REFERENCE_RAR` to a reference `rar` 7.23 and every row is put
//! to it as well: that is how the table was checked.
//!
//! NOT pinned, because no specification states it yet: `-sc<charset>l`, which makes rar
//! read a list in the charset named whatever its marks say (measured:
//! `-scul` over a UTF-8 list and `-scfl` over a UTF-16 list select
//! nothing, exit 10). SPEC-CLI does not state `-sc`, and rarfast reads a
//! list by its own marks under every `-sc`.

#[path = "support/exe_copy.rs"]
mod exe_copy;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn work(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rarfast-lists-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(exe: &Path, dir: &Path, args: &[&str]) -> Output {
    exe_copy::output_of(
        Command::new(exe)
            .args(args)
            .current_dir(dir)
            .stdin(Stdio::null()),
    )
    .unwrap_or_else(|err| panic!("{} could not be run: {err}", exe.display()))
}

/// rarfast as itself and as `rar`, and the reference when one is named.
fn tools(dir: &Path) -> Vec<(String, PathBuf)> {
    let rar = exe_copy::tool_named(dir, "rar");
    exe_copy::copy_executable(&exe_copy::rarfast(), &rar);
    let mut tools = vec![
        ("rarfast".to_owned(), exe_copy::rarfast()),
        ("rarfast-as-rar".to_owned(), rar),
    ];
    if let Some(reference) = std::env::var_os("RARKIT_REFERENCE_RAR") {
        tools.push(("reference".to_owned(), PathBuf::from(reference)));
    }
    tools
}

/// The sorted member names of `archive`, by rarfast's bare listing.
fn members(archive: &Path) -> Vec<String> {
    let dir = archive.parent().unwrap();
    let name = archive.file_name().unwrap().to_str().unwrap();
    let out = run(&exe_copy::rarfast(), dir, &["lb", name]);
    assert_eq!(out.status.code(), Some(0), "lb {name}: {out:?}");
    let mut names: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    names.sort();
    names
}

/// The sorted names of the files directly in `dir`.
fn files(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// One measured row.
struct Row {
    /// The command line, run in `w`; the list is `../l.lst`.
    args: &'static str,
    /// The list file's bytes.
    list: &'static [u8],
    /// Members an archive `arc.rar` is first made of, by the tool itself;
    /// empty for no archive.
    seed: &'static [&'static str],
    exit: i32,
    /// The files left in `w`.
    left: &'static [&'static str],
    /// The members of `arc.rar` after the run; `None` for no archive.
    members: Option<&'static [&'static str]>,
    /// What stdout must hold, when anything.
    says: &'static str,
}

/// Runs every row on every tool, in `w` holding `fixture`, and reports
/// every disagreement at once.
fn check(tag: &str, fixture: &[(&str, &[u8])], rows: &[Row]) {
    let base = work(tag);
    let tools = tools(&base);
    let mut wrong = Vec::new();
    for (tool, exe) in &tools {
        for (at, row) in rows.iter().enumerate() {
            let dir = base.join(format!("{tool}-{at}"));
            let w = dir.join("w");
            std::fs::create_dir_all(&w).unwrap();
            for (name, data) in fixture {
                std::fs::write(w.join(name), data).unwrap();
            }
            std::fs::write(dir.join("l.lst"), row.list).unwrap();
            if !row.seed.is_empty() {
                let mut args = vec!["a", "-idq", "-m0", "arc.rar"];
                args.extend(row.seed);
                let out = run(exe, &w, &args);
                assert_eq!(out.status.code(), Some(0), "{tool}: seed: {out:?}");
            }
            let args: Vec<&str> = row.args.split(' ').collect();
            let out = run(exe, &w, &args);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let got_members = w
                .join("arc.rar")
                .exists()
                .then(|| members(&w.join("arc.rar")));
            let want_members = row
                .members
                .map(|m| m.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
            let got = (out.status.code(), files(&w), got_members);
            let want = (
                Some(row.exit),
                row.left.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
                want_members,
            );
            if got != want || !stdout.contains(row.says) {
                wrong.push(format!(
                    "{tool} `{}` list {:?}:\n  got  {got:?}\n  want {want:?}\n  stdout {stdout:?}\n  \
                     stderr {:?}",
                    row.args,
                    String::from_utf8_lossy(row.list),
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
        }
    }
    let _ = std::fs::remove_dir_all(&base);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

const FIXTURE: [(&str, &[u8]); 3] = [
    ("target.txt", b"tttt"),
    ("other.txt", b"ooo"),
    ("keep.dat", b"k"),
];
const ALL: &[&str] = &["keep.dat", "other.txt", "target.txt"];
const ALL_AND_ARC: &[&str] = &["arc.rar", "keep.dat", "other.txt", "target.txt"];
const PAIR: &[&str] = &["other.txt", "target.txt"];

/// A row that selects nothing: `WARNING: No files`, exit 10, no archive,
/// every file left.
const fn none(args: &'static str, list: &'static [u8]) -> Row {
    Row {
        args,
        list,
        seed: &[],
        exit: 10,
        left: ALL,
        members: None,
        says: "WARNING: No files",
    }
}

/// Item 1 and the new-archive half of item 3: omitted, empty, line ends
/// only, a remark only, and one name, for `a`, `m` and `u`.
#[test]
fn a_list_with_no_name_selects_nothing() {
    let one = b"target.txt\n";
    check(
        "empty",
        &FIXTURE,
        &[
            none("a -m0 arc @../l.lst", b""),
            none("a -m0 arc @../l.lst", b"\n\n"),
            none("a -m0 arc @../l.lst", b"\r\n"),
            none("a -m0 arc @../l.lst", b"// only a remark\n"),
            none("a -m0 arc @../l.lst @../l.lst", b""),
            none("m -m0 arc @../l.lst", b""),
            none("m -m0 arc @../l.lst", b"\n\n"),
            none("m -m0 arc @../l.lst", b"\r\n"),
            none("m -m0 arc @../l.lst", b"// only a remark\n"),
            none("u -m0 arc @../l.lst", b""),
            none("u -m0 arc @../l.lst", b"\n\n"),
            none("f -m0 arc", b""),
            Row {
                args: "a -m0 arc @../l.lst",
                list: one,
                seed: &[],
                exit: 0,
                left: ALL_AND_ARC,
                members: Some(&["target.txt"]),
                says: "Done",
            },
            Row {
                args: "m -m0 arc @../l.lst",
                list: one,
                seed: &[],
                exit: 0,
                left: &["arc.rar", "keep.dat", "other.txt"],
                members: Some(&["target.txt"]),
                says: "Done",
            },
            Row {
                args: "u -m0 arc @../l.lst",
                list: one,
                seed: &[],
                exit: 0,
                left: ALL_AND_ARC,
                members: Some(&["target.txt"]),
                says: "Done",
            },
            // Omitted: the implicit `*` (SPEC-CLI 15.2 Z1, Z2), `u` included.
            Row {
                args: "a -m0 arc",
                list: b"",
                seed: &[],
                exit: 0,
                left: ALL_AND_ARC,
                members: Some(ALL),
                says: "Done",
            },
            Row {
                args: "m -m0 arc",
                list: b"",
                seed: &[],
                exit: 0,
                left: &["arc.rar"],
                members: Some(ALL),
                says: "Done",
            },
            Row {
                args: "u -m0 arc",
                list: b"",
                seed: &[],
                exit: 0,
                left: ALL_AND_ARC,
                members: Some(ALL),
                says: "Done",
            },
            // The editors and the readers already said nothing selected.
            Row {
                args: "d arc @../l.lst",
                list: b"\n",
                seed: PAIR,
                exit: 10,
                left: ALL_AND_ARC,
                members: Some(PAIR),
                says: "No files to delete",
            },
            Row {
                args: "t arc @../l.lst",
                list: b"",
                seed: PAIR,
                exit: 10,
                left: ALL_AND_ARC,
                members: Some(PAIR),
                says: "No files to extract",
            },
        ],
    );
}

/// The forms of item 2 that name `target.txt` alone.
const ONE_NAME: [&[u8]; 5] = [
    b"\xef\xbb\xbftarget.txt\n",
    b"\"target.txt\"\n",
    b"target.txt // remark\n",
    b"target.txt  \n",
    b"target.txt\r",
];

/// The forms that name `target.txt` and `other.txt`.
const TWO_NAMES: [&[u8]; 3] = [
    b"\xef\xbb\xbftarget.txt\nother.txt\n",
    // UTF-16LE with its mark, as Notepad saves `Unicode`.
    b"\xff\xfet\0a\0r\0g\0e\0t\0.\0t\0x\0t\0\n\0o\0t\0h\0e\0r\0.\0t\0x\0t\0\n\0",
    b"target.txt\rother.txt\r",
];

/// Item 2: every form, as an exclusion under `m` and `d`, as an inclusion
/// under `a` (also with `-n@`), and as a selection under `lb`.
#[test]
fn every_command_reads_a_list_by_one_rule() {
    let mut rows = Vec::new();
    for list in ONE_NAME {
        rows.extend([
            Row {
                args: "m -m0 arc *.txt -x@../l.lst",
                list,
                seed: &[],
                exit: 0,
                left: &["arc.rar", "keep.dat", "target.txt"],
                members: Some(&["other.txt"]),
                says: "Done",
            },
            Row {
                args: "d arc *.txt -x@../l.lst",
                list,
                seed: PAIR,
                exit: 0,
                left: ALL_AND_ARC,
                members: Some(&["target.txt"]),
                says: "Done",
            },
            Row {
                args: "a -m0 arc @../l.lst",
                list,
                seed: &[],
                exit: 0,
                left: ALL_AND_ARC,
                members: Some(&["target.txt"]),
                says: "Done",
            },
            Row {
                args: "a -m0 arc -n@../l.lst *",
                list,
                seed: &[],
                exit: 0,
                left: ALL_AND_ARC,
                members: Some(&["target.txt"]),
                says: "Done",
            },
            Row {
                args: "lb arc @../l.lst",
                list,
                seed: PAIR,
                exit: 0,
                left: ALL_AND_ARC,
                members: Some(PAIR),
                says: "target.txt\n",
            },
        ]);
    }
    for list in TWO_NAMES {
        rows.extend([
            Row {
                args: "m -m0 arc *.txt -x@../l.lst",
                list,
                seed: &[],
                exit: 10,
                left: ALL,
                members: None,
                says: "WARNING: No files",
            },
            Row {
                args: "d arc *.txt -x@../l.lst",
                list,
                seed: PAIR,
                exit: 10,
                left: ALL_AND_ARC,
                members: Some(PAIR),
                says: "No files to delete",
            },
            Row {
                args: "a -m0 arc @../l.lst",
                list,
                seed: &[],
                exit: 0,
                left: ALL_AND_ARC,
                members: Some(PAIR),
                says: "Done",
            },
            Row {
                args: "a -m0 arc -n@../l.lst *",
                list,
                seed: &[],
                exit: 0,
                left: ALL_AND_ARC,
                members: Some(PAIR),
                says: "Done",
            },
            Row {
                args: "lb arc @../l.lst",
                list,
                seed: PAIR,
                exit: 0,
                left: ALL_AND_ARC,
                members: Some(PAIR),
                says: "other.txt\ntarget.txt\n",
            },
        ]);
    }
    // The charset switch that agrees with the list's own mark changes
    // nothing (the other way round is the owed `-sc` item above).
    rows.extend([
        Row {
            args: "a -m0 -scfl arc @../l.lst",
            list: TWO_NAMES[0],
            seed: &[],
            exit: 0,
            left: ALL_AND_ARC,
            members: Some(PAIR),
            says: "Done",
        },
        Row {
            args: "a -m0 -scul arc @../l.lst",
            list: TWO_NAMES[1],
            seed: &[],
            exit: 0,
            left: ALL_AND_ARC,
            members: Some(PAIR),
            says: "Done",
        },
    ]);
    check("forms", &FIXTURE, &rows);
}

/// What stands before a name is part of it: with both ` target.txt` and
/// `target.txt` there, a list line ` target.txt` names the first only.
/// Unix only: Windows keeps no file whose name begins with a space.
#[cfg(unix)]
#[test]
fn a_leading_space_is_part_of_the_name() {
    let fixture: [(&str, &[u8]); 4] = [
        ("target.txt", b"tttt"),
        ("other.txt", b"ooo"),
        (" target.txt", b"sp"),
        ("keep.dat", b"k"),
    ];
    let every = &[" target.txt", "keep.dat", "other.txt", "target.txt"];
    let every_and_arc = &[
        " target.txt",
        "arc.rar",
        "keep.dat",
        "other.txt",
        "target.txt",
    ];
    let list = b" target.txt\n";
    check(
        "space",
        &fixture,
        &[
            Row {
                args: "a -m0 arc @../l.lst",
                list,
                seed: &[],
                exit: 0,
                left: every_and_arc,
                members: Some(&[" target.txt"]),
                says: "Done",
            },
            Row {
                args: "m -m0 arc *.txt -x@../l.lst",
                list,
                seed: &[],
                exit: 0,
                left: &[" target.txt", "arc.rar", "keep.dat"],
                members: Some(PAIR),
                says: "Done",
            },
            // The seeded archive holds no ` target.txt`, so nothing is
            // protected: both go, and the empty archive is erased.
            Row {
                args: "d arc *.txt -x@../l.lst",
                list,
                seed: PAIR,
                exit: 0,
                left: every,
                members: None,
                says: "Erasing empty archive",
            },
        ],
    );
}
