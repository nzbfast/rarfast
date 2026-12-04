//! `d` and `rn` select members with every switch the read commands
//! select with, and the answers are rar 7.23's.
//!
//! Until 17 Nov 2026 `d` and `rn` honoured `-n` and `-x` alone
//! (`edit_honours_x_and_n.rs`) and dropped `-sl`, `-sm`, the time filters,
//! `-ed` and `-e[+]<attr>` on the floor: `rarfast d -sl1 arc.rar '*'`
//! deleted every member, erased the archive file and exited 0, where the
//! reference keeps every file (none is under one byte) and deletes the
//! directory alone. It was reproduced at
//! f7037b74d4.
//!
//! [`ROWS`] was measured on 17 Nov 2026 with `rar` 7.23 (an Apple silicon
//! Mac) over the archive [`Work::new`] builds with rarfast, a fresh copy
//! of it a row:
//!
//! ```text
//! <arguments after the command> => <exit> | <members left, sorted>
//! ```
//!
//! What the rows show: each switch keeps a member out of the command as
//! it keeps it out of a listing. A directory is never size filtered
//! (`d -sl1` still deletes `s`, and `d -sl3 arc.rar s` deletes `s` and
//! not the 10 byte file in it). `-ta` and `-tb` compare the modification
//! time, `-ed` leaves directories alone, and `-e+A` over these Unix
//! members selects nothing: `d` then says so, exit 10, and the archive is
//! as it was.
//!
//! The second half is an archive holding an older VERSION of a file
//! (`f.txt;1`, written by `rar a -ver`), which stores the same name as
//! the file itself. The reference's `d` and `rn` act on the one the mask
//! names and leave the other (`d arc.rar f.txt` keeps `f.txt;1`); the
//! engine's edit names a member by the name it stores, and would remove
//! or rename both. rarfast refuses such a line and changes nothing. Until
//! then `d arc.rar f.txt` deleted both.
//!
//! Width and memory: every rarfast call states `-mt1`; the archives are
//! under 6 KiB.

#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, SystemTime};

/// `name, bytes, modification time (Unix seconds)`. 2 Jan 2020, 2 Jan
/// 2023, 2 Jan 2025 and 1 Jun 2025, each a day or more from every
/// boundary a row names, whatever the zone.
const FILES: [(&str, usize, u64); 4] = [
    ("a.txt", 2, 1_577_923_200),
    ("b.txt", 3, 1_672_617_600),
    ("c.bin", 5000, 1_735_776_000),
    ("s/d.txt", 10, 1_748_736_000),
];

/// The directory `s`'s own time: 1 Jun 2025.
const DIRECTORY_TIME: u64 = 1_748_736_000;

/// The members of the archive, sorted.
const MEMBERS: &str = "a.txt b.txt c.bin s s/d.txt";

/// rar 7.23, 17 Nov 2026. The arguments are typed with no shell between,
/// so `*` is the program's own.
const ROWS: &str = "\
d -sl1 arc.rar * => 0 | a.txt b.txt c.bin s/d.txt
d -sl3 arc.rar * => 0 | b.txt c.bin s/d.txt
d -sl4 arc.rar * => 0 | c.bin s/d.txt
d -sm3 arc.rar * => 0 | a.txt b.txt
d -sm1000000 arc.rar * => 0 | a.txt b.txt c.bin s/d.txt
d -sm0 arc.rar * => 0 | (erased)
d -sl3 arc.rar s => 0 | a.txt b.txt c.bin s/d.txt
d -sl3 -x*.bin arc.rar * => 0 | b.txt c.bin s/d.txt
d -sl3 -x*.txt arc.rar * => 0 | a.txt b.txt c.bin s/d.txt
d -ta20220101000000 arc.rar * => 0 | a.txt
d -tb20220101000000 arc.rar * => 0 | b.txt c.bin s s/d.txt
d -ta20240101000000 -tb20250301000000 arc.rar * => 0 | a.txt b.txt s s/d.txt
d -ed arc.rar * => 0 | s
d -eA arc.rar * => 0 | (erased)
d -e+A arc.rar * => 10 | a.txt b.txt c.bin s s/d.txt
rn -sl3 arc.rar a.txt z.txt => 0 | b.txt c.bin s s/d.txt z.txt
rn -sm3 arc.rar a.txt z.txt => 0 | a.txt b.txt c.bin s s/d.txt
rn -tb20220101000000 arc.rar c.bin z.bin => 0 | a.txt b.txt c.bin s s/d.txt
rn -ta20220101000000 arc.rar c.bin z.bin => 0 | a.txt b.txt s s/d.txt z.bin
rn -sl3 arc.rar s q => 0 | a.txt b.txt c.bin q s/d.txt
rn -ed arc.rar s q => 0 | a.txt b.txt c.bin q/d.txt s
rn -e+A arc.rar a.txt z.txt => 0 | a.txt b.txt c.bin s s/d.txt";

/// `f.txt;1` (3 bytes), `g.txt` (2) and `f.txt` (6), in that order:
/// `rar a -ver` of `f.txt` and `g.txt`, then of `f.txt` changed (rar
/// 7.23, macOS, 17 Nov 2026).
const VERSIONED: &[u8] = include_bytes!("edit-selection/versions-rar723.rar");

struct Work(PathBuf);

impl Work {
    fn empty(tag: &str) -> Work {
        let dir = std::env::temp_dir().join(format!(
            "rarfast-edit-switches-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Work(dir)
    }

    /// A fresh directory holding `first.rar`, [`FILES`] stored with their
    /// times.
    fn new(tag: &str) -> Work {
        let work = Work::empty(tag);
        for (name, size, time) in FILES {
            let path = work.0.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, vec![b'x'; size]).unwrap();
            stamp(&path, time);
        }
        stamp(&work.0.join("s"), DIRECTORY_TIME);
        let made = work.run(&[
            "a",
            "-idq",
            "-r",
            "-m0",
            "first.rar",
            "a.txt",
            "b.txt",
            "c.bin",
            "s",
        ]);
        assert!(made.status.success(), "{made:?}");
        work
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_rarfast"))
            .current_dir(&self.0)
            .arg(args[0])
            .arg("-mt1")
            .args(&args[1..])
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    /// The members of `arc.rar`, sorted, every version among them, or
    /// `(erased)` when it is gone.
    fn members(&self) -> String {
        if !self.0.join("arc.rar").exists() {
            return "(erased)".to_owned();
        }
        let listed = self.run(&["lb", "-ver", "arc.rar"]);
        assert!(listed.status.success(), "{listed:?}");
        let text = String::from_utf8(listed.stdout).unwrap();
        let mut names: Vec<&str> = text.lines().collect();
        names.sort_unstable();
        names.join(" ")
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Sets `path`'s modification time, a directory's too.
fn stamp(path: &Path, unix_seconds: u64) {
    let at = SystemTime::UNIX_EPOCH + Duration::from_secs(unix_seconds);
    std::fs::File::open(path).unwrap().set_modified(at).unwrap();
}

#[test]
fn d_and_rn_select_with_the_size_time_and_attribute_switches_as_the_reference_does() {
    let work = Work::new("rows");
    let mut wrong = Vec::new();
    for row in ROWS.lines() {
        let (line, answer) = row.split_once(" => ").unwrap();
        let (exit, left) = answer.split_once(" | ").unwrap();
        std::fs::copy(work.0.join("first.rar"), work.0.join("arc.rar")).unwrap();
        let args: Vec<&str> = line.split(' ').collect();
        let mut with_quiet = vec![args[0], "-idq"];
        with_quiet.extend_from_slice(&args[1..]);
        let output = work.run(&with_quiet);
        let got_exit = output
            .status
            .code()
            .map_or("signal".to_owned(), |c| c.to_string());
        let got_left = work.members();
        if got_exit != exit || got_left != left {
            wrong.push(format!(
                "{line}\n  rar 7.23: exit {exit}, left {left}\n  rarfast:  exit {got_exit}, \
                 left {got_left}\n  stderr: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        let _ = std::fs::remove_file(work.0.join("arc.rar"));
    }
    assert!(
        wrong.is_empty(),
        "{} rows differ:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    // The archive itself, before any row: what every row starts from.
    std::fs::copy(work.0.join("first.rar"), work.0.join("arc.rar")).unwrap();
    assert_eq!(work.members(), MEMBERS);
}

#[test]
fn a_filter_on_a_time_no_command_judges_is_refused_and_nothing_changes() {
    let work = Work::new("refused-time");
    let before = std::fs::read(work.0.join("first.rar")).unwrap();
    for args in [
        ["d", "-tac20220101000000", "arc.rar", "*", ""],
        ["d", "-tba20220101000000", "arc.rar", "*", ""],
        ["rn", "-tnc1d", "arc.rar", "a.txt", "z.txt"],
    ] {
        std::fs::copy(work.0.join("first.rar"), work.0.join("arc.rar")).unwrap();
        let args: Vec<&str> = args.into_iter().filter(|arg| !arg.is_empty()).collect();
        let output = work.run(&args);
        assert_eq!(output.status.code(), Some(7), "{args:?}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("not honoured yet"),
            "{args:?}: {output:?}"
        );
        assert_eq!(
            std::fs::read(work.0.join("arc.rar")).unwrap(),
            before,
            "{args:?}"
        );
    }
}

/// `d` or `rn` over [`VERSIONED`]: the exit, the members left, and stderr.
fn over_versions(tag: &str, args: &[&str]) -> (Option<i32>, String, String) {
    let work = Work::empty(tag);
    std::fs::write(work.0.join("arc.rar"), VERSIONED).unwrap();
    let output = work.run(args);
    (
        output.status.code(),
        work.members(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn an_edit_that_would_reach_a_member_it_did_not_select_is_refused() {
    const ALL: &str = "f.txt f.txt;1 g.txt";
    // rar 7.23 acts on one of the two and keeps the other; the engine
    // cannot, so the line is refused and the archive is as it was.
    for (tag, args) in [
        ("d-file", &["d", "-idq", "arc.rar", "f.txt"][..]),
        ("d-version", &["d", "-idq", "arc.rar", "f.txt;1"]),
        ("d-size", &["d", "-idq", "-sl4", "arc.rar", "*"]),
        ("d-exclude", &["d", "-idq", "-xf.txt", "arc.rar", "*"]),
        ("rn-file", &["rn", "-idq", "arc.rar", "f.txt", "h.txt"]),
    ] {
        let (exit, left, stderr) = over_versions(tag, args);
        assert_ne!(exit, Some(0), "{args:?}");
        assert_eq!(left, ALL, "{args:?}");
        assert!(
            stderr.contains("cannot be changed apart"),
            "{args:?}: {stderr}"
        );
    }
    // Where every member of the name goes, or none of them, the line is
    // the reference's (rar 7.23, 17 Nov 2026).
    for (tag, args, left) in [
        ("d-all", &["d", "-idq", "arc.rar", "*"][..], "(erased)"),
        (
            "d-other",
            &["d", "-idq", "arc.rar", "g.txt"],
            "f.txt f.txt;1",
        ),
        (
            "rn-other",
            &["rn", "-idq", "arc.rar", "g.txt", "h.txt"],
            "f.txt f.txt;1 h.txt",
        ),
        // `-sl4` leaves `f.txt` (6 bytes) out, and the mask does not name
        // `f.txt;1`: nothing is renamed, exit 0 (rar 7.23, 19 Nov 2026;
        // refused until then, when masks matched the stored name).
        (
            "rn-size",
            &["rn", "-idq", "-sl4", "arc.rar", "f.txt", "h.txt"],
            "f.txt f.txt;1 g.txt",
        ),
    ] {
        let (exit, got, stderr) = over_versions(tag, args);
        assert_eq!(exit, Some(0), "{args:?}: {stderr}");
        assert_eq!(got, left, "{args:?}");
    }
}

/// `f.txt;1` (3 bytes) and `g.txt` (2): [`VERSIONED`] after `rar d
/// arc.rar f.txt` (rar 7.23, macOS, 19 Nov 2026), an older version with
/// no current file beside it.
const LONE_VERSION: &[u8] = include_bytes!("edit-selection/lone-version-rar723.rar");

/// `rn` over [`LONE_VERSION`] (or [`VERSIONED`] with `both`): the exit,
/// the members left, and stderr.
fn rename_over(tag: &str, both: bool, args: &[&str]) -> (Option<i32>, String, String) {
    let work = Work::empty(tag);
    let base = if both { VERSIONED } else { LONE_VERSION };
    std::fs::write(work.0.join("arc.rar"), base).unwrap();
    let output = work.run(args);
    (
        output.status.code(),
        work.members(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// SPEC-F 3.2.6.4 V6: `rn`'s masks match a member by its name WITH an
/// older version's number, as `d`'s do. Measured against rar 7.23 on
/// macOS, 19 Nov 2026: the new name is built from that name, and its `;n`
/// becomes the member's version. Every row below that keeps the version
/// is the reference's answer; the rows that would change it are refused
/// by name, nothing changed, where the reference renames (`rn 'f.txt;1'
/// h.txt` gives it `h.txt`, a current file): rarkit's rewrite cannot set
/// a version record. Reproduced 19 Nov 2026 (sweep item CLI-6): `rn
/// 'f.txt;1' h.txt` renamed nothing and exited 0, and `rn f.txt h.txt`
/// over `f.txt;1` alone was refused, exit 2, where the reference renames
/// nothing and exits 0.
#[test]
fn rn_matches_the_name_with_its_version_number() {
    for (tag, both, args, left) in [
        // The reference's answers.
        ("plain", false, &["f.txt", "h.txt"][..], "f.txt;1 g.txt"),
        ("keep", false, &["f.txt;1", "h.txt;1"], "g.txt h.txt;1"),
        ("star", false, &["f*", "k*"], "g.txt kf.txt;1"),
        ("path", false, &["*", "q/*"], "q/f.txt;1 q/g.txt"),
        (
            "path-both",
            true,
            &["*", "q/*"],
            "q/f.txt q/f.txt;1 q/g.txt",
        ),
    ] {
        let mut line = vec!["rn", "-idq", "arc.rar"];
        line.extend(args);
        let (exit, got, stderr) = rename_over(tag, both, &line);
        assert_eq!(exit, Some(0), "{line:?}: {stderr}");
        assert_eq!(got, left, "{line:?}: {stderr}");
    }
    for (tag, both, args, why) in [
        // The reference: `g.txt h.txt`, version 0.
        (
            "to-current",
            false,
            &["f.txt;1", "h.txt"][..],
            "version number",
        ),
        // The reference: `f.txt g.txt h.txt;1`; the engine names the
        // version and the file by one stored name.
        (
            "shared",
            true,
            &["f.txt;1", "h.txt;1"],
            "cannot be changed apart",
        ),
        (
            "shared-current",
            true,
            &["f.txt;1", "h.txt"],
            "version number",
        ),
    ] {
        let mut line = vec!["rn", "-idq", "arc.rar"];
        line.extend(args);
        let (exit, got, stderr) = rename_over(tag, both, &line);
        let all = if both {
            "f.txt f.txt;1 g.txt"
        } else {
            "f.txt;1 g.txt"
        };
        assert_eq!(exit, Some(2), "{line:?}: {stderr}");
        assert_eq!(got, all, "{line:?}: changed");
        assert!(stderr.contains(why), "{line:?}: {stderr}");
    }
}
