//! `a` and `m` with no file argument take the mask `*`: SPEC-CLI 15.2.
//!
//! Measured on rar 7.23 for macOS arm64 (rows `nomask-*`): `rar a
//! ../e.rar` in a directory holding `a.txt` and `sub/b.txt` stores
//! `a.txt` and not `sub`, the same as `rar a ../e.rar *` (Z1); `-r` stores
//! `a.txt`, `sub` and `sub/b.txt`; the archive being written is never one
//! of the names taken, also when it lies in that directory; `m` stores
//! and DELETES every file directly there (Z2); a directory with nothing
//! in it is `WARNING: No files`, no archive, exit 10 (Z3). Hidden files
//! are taken as section 3's `*` takes them (C4). Before this rarfast
//! archived nothing and exited 10 on every row.
//!
//! `u` with no file argument takes the same `*` since 1 Dec 2026, pinned
//! beside the list files that select nothing in
//! `tests/list_files_on_every_command.rs`. `f` and `mf` are not pinned
//! here: 15.2 calls them NOT MEASURED.

#[path = "support/exe_copy.rs"]
mod exe_copy;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn work(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rarfast-nomask-{}-{tag}", std::process::id()));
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

fn tools(dir: &Path) -> [(&'static str, PathBuf); 2] {
    let rar = exe_copy::tool_named(dir, "rar");
    exe_copy::copy_executable(&exe_copy::rarfast(), &rar);
    [("rarfast", exe_copy::rarfast()), ("rar", rar)]
}

/// `<dir>/src` holding `a.txt`, `.hidden` and `sub/b.txt`.
fn tree(dir: &Path) -> PathBuf {
    let src = dir.join("src");
    std::fs::create_dir_all(src.join("sub")).unwrap();
    std::fs::write(src.join("a.txt"), b"a\n").unwrap();
    std::fs::write(src.join(".hidden"), b"h\n").unwrap();
    std::fs::write(src.join("sub/b.txt"), b"b\n").unwrap();
    src
}

/// The sorted member names of `archive`, by rarfast's own bare listing,
/// with `/` between components on every host.
///
/// A Windows listing prints a member's separator as a backslash (SPEC-CLI
/// 9.8), while the archive stores `/` (SPEC-G 3.4.5, Names), so the
/// printed form is put back to the stored one there. On a unix host a
/// backslash is a character of a name and is left alone.
fn members(archive: &Path) -> Vec<String> {
    let dir = archive.parent().unwrap();
    let name = archive.file_name().unwrap().to_str().unwrap();
    let out = run(&exe_copy::rarfast(), dir, &["lb", name]);
    assert_eq!(out.status.code(), Some(0), "lb {name}: {out:?}");
    let mut names: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            if cfg!(windows) {
                l.replace('\\', "/")
            } else {
                l.to_owned()
            }
        })
        .collect();
    names.sort();
    names
}

/// Whether the bytes of `archive` hold `name` as it is stored. `-m0`
/// leaves the headers in the clear.
fn stores(archive: &Path, name: &str) -> bool {
    let bytes = std::fs::read(archive).expect("the archive");
    bytes.windows(name.len()).any(|w| w == name.as_bytes())
}

fn assert_ok(row: &str, out: &Output) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{row}: exit; stdout {:?} stderr {:?}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Z1: the files directly there, as `*` takes them; `-r` everything.
#[test]
fn a_with_no_file_argument_takes_star() {
    let base = work("a");
    let tools = tools(&base);
    for (tool, exe) in &tools {
        for (switches, wanted) in [
            (&["-m0"][..], &[".hidden", "a.txt"][..]),
            (
                &["-r", "-m0"][..],
                &[".hidden", "a.txt", "sub", "sub/b.txt"][..],
            ),
        ] {
            let row = format!("{tool} a {}", switches.join(" "));
            let dir = base.join(format!("{tool}{}", switches.join("")));
            let src = tree(&dir);
            let mut args = vec!["a"];
            args.extend(switches);
            args.push("../e.rar");
            let out = run(exe, &src, &args);
            assert_ok(&row, &out);
            assert_eq!(members(&dir.join("e.rar")), wanted, "{row}: the members");
            if wanted.contains(&"sub/b.txt") {
                // The stored name has `/` on every host, whatever the
                // listing prints (SPEC-G 3.4.5, Names).
                let e = dir.join("e.rar");
                assert!(stores(&e, "sub/b.txt"), "{row}: sub/b.txt not stored");
                assert!(!stores(&e, "sub\\b.txt"), "{row}: a backslash stored");
            }
            let mut star = vec!["a"];
            star.extend(switches);
            star.extend(["../star.rar", "*"]);
            assert_ok(&format!("{row} *"), &run(exe, &src, &star));
            assert_eq!(
                members(&dir.join("e.rar")),
                members(&dir.join("star.rar")),
                "{row}: not the members `*` takes"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&base);
}

/// Z1: the archive being written, in the directory itself, is not taken.
#[test]
fn the_archive_being_written_is_not_taken() {
    let base = work("inside");
    let dir = base.join("row");
    let src = tree(&dir);
    let out = run(&exe_copy::rarfast(), &src, &["a", "-m0", "e.rar"]);
    assert_ok("a e.rar", &out);
    assert_eq!(members(&src.join("e.rar")), [".hidden", "a.txt"]);
    let _ = std::fs::remove_dir_all(&base);
}

/// Z2: `m` stores and deletes every file directly there.
#[test]
fn m_with_no_file_argument_moves_the_files() {
    let base = work("m");
    let tools = tools(&base);
    for (tool, exe) in &tools {
        let row = format!("{tool} m");
        let dir = base.join(format!("{tool}-row"));
        let src = tree(&dir);
        let out = run(exe, &src, &["m", "-m0", "../e.rar"]);
        assert_ok(&row, &out);
        assert_eq!(members(&dir.join("e.rar")), [".hidden", "a.txt"], "{row}");
        assert!(!src.join("a.txt").exists(), "{row}: a.txt was not moved");
        assert!(
            !src.join(".hidden").exists(),
            "{row}: .hidden was not moved"
        );
        assert!(src.join("sub/b.txt").exists(), "{row}: sub/b.txt was taken");
    }
    let _ = std::fs::remove_dir_all(&base);
}

/// Z3: nothing there is `WARNING: No files`, no archive, exit 10.
#[test]
fn an_empty_directory_is_no_files() {
    let base = work("empty");
    let tools = tools(&base);
    for (tool, exe) in &tools {
        let src = base.join(format!("{tool}-src"));
        std::fs::create_dir_all(&src).unwrap();
        let out = run(exe, &src, &["a", "-m0", "../e.rar"]);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            out.status.code(),
            Some(10),
            "{tool}: exit; stdout {stdout:?}"
        );
        assert!(
            stdout.contains("WARNING: No files"),
            "{tool}: stdout {stdout:?}"
        );
        assert!(
            !base.join("e.rar").exists(),
            "{tool}: an archive was written"
        );
    }
    let _ = std::fs::remove_dir_all(&base);
}
