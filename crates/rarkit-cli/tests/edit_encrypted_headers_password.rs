//! The editing commands, and `-k` beside a create, over an archive whose
//! HEADERS are encrypted: the password `-p<pwd>` gives is the one the
//! archive is opened with (SPEC-CLI 11.2 H10). With the right one `d`,
//! `rn` and `k` work and the archive keeps its encrypted headers; with a
//! wrong one, or none, exit 11 and the archive is byte for byte as it
//! was. Until 11 Nov 2026 every edit opened the archive with no password
//! at all: `d -psecret` answered `Cannot open`, and `a -hpsecret -k`
//! wrote the archive, failed to lock it, exited 10 and left it unlocked.
//! One process at a time over two files of a few bytes.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn run(dir: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let done = Command::new(env!("CARGO_BIN_EXE_rarfast"))
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (
        done.status.code(),
        String::from_utf8_lossy(&done.stdout).into_owned(),
        String::from_utf8_lossy(&done.stderr).into_owned(),
    )
}

/// A fresh directory with `arc.rar`, two members, headers encrypted under
/// `secret`.
fn encrypted(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rarfast-edit-hp-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("f.txt"), b"first\n").unwrap();
    std::fs::write(dir.join("g.txt"), b"second\n").unwrap();
    let (code, _, stderr) = run(
        &dir,
        &["a", "-idq", "-hpsecret", "arc.rar", "f.txt", "g.txt"],
    );
    assert_eq!(code, Some(0), "{stderr}");
    dir
}

fn names(dir: &Path) -> String {
    run(dir, &["lb", "-psecret", "arc.rar"]).1
}

/// The archive's headers cannot be read without the password.
fn still_encrypted(dir: &Path) -> bool {
    run(dir, &["lb", "-p-", "arc.rar"]).0 != Some(0)
}

/// NOT YET: the library's edit (`rarkit::edit`) refuses to rewrite an
/// archive whose headers are encrypted, so with the right password the
/// command reaches the archive and is then refused by name (the test
/// below). Once the library writes such an archive, this is H10.
#[test]
#[ignore = "rarkit::edit does not yet rewrite an archive with encrypted headers"]
fn the_right_password_edits_a_header_encrypted_archive() {
    let dir = encrypted("right");
    let (code, stdout, stderr) = run(&dir, &["d", "-psecret", "arc.rar", "g.txt"]);
    assert_eq!(code, Some(0), "d: {stdout}{stderr}");
    assert_eq!(names(&dir), "f.txt\n");
    assert!(still_encrypted(&dir), "d left the headers in the clear");
    let (code, stdout, stderr) = run(&dir, &["rn", "-psecret", "arc.rar", "f.txt", "z.txt"]);
    assert_eq!(code, Some(0), "rn: {stdout}{stderr}");
    assert_eq!(names(&dir), "z.txt\n");
    assert!(still_encrypted(&dir), "rn left the headers in the clear");
    let (code, stdout, stderr) = run(&dir, &["k", "-psecret", "arc.rar"]);
    assert_eq!(code, Some(0), "k: {stdout}{stderr}");
    // Locked: a further edit is refused, exit 4.
    let (code, _, _) = run(&dir, &["rn", "-psecret", "arc.rar", "z.txt", "y.txt"]);
    assert_eq!(code, Some(4), "k did not lock");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_wrong_password_or_none_is_exit_11_and_changes_nothing() {
    let dir = encrypted("wrong");
    let before = std::fs::read(dir.join("arc.rar")).unwrap();
    for args in [
        &["d", "-pwrong", "arc.rar", "g.txt"][..],
        &["d", "arc.rar", "g.txt"],
        &["rn", "-pwrong", "arc.rar", "f.txt", "z.txt"],
        &["rn", "arc.rar", "f.txt", "z.txt"],
        &["k", "-pwrong", "arc.rar"],
        &["k", "arc.rar"],
    ] {
        let (code, stdout, stderr) = run(&dir, args);
        assert_eq!(code, Some(11), "{args:?}: {stdout}{stderr}");
        assert!(
            std::fs::read(dir.join("arc.rar")).unwrap() == before,
            "{args:?} changed the archive"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_create_with_hp_and_k_locks_the_archive() {
    let dir = std::env::temp_dir().join(format!("rarfast-edit-hp-{}-create-k", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("f.txt"), b"first\n").unwrap();
    std::fs::write(dir.join("g.txt"), b"second\n").unwrap();
    let (code, stdout, stderr) = run(
        &dir,
        &["a", "-idq", "-hpsecret", "-k", "arc.rar", "f.txt", "g.txt"],
    );
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert_eq!(names(&dir), "f.txt\ng.txt\n");
    assert!(still_encrypted(&dir));
    let (code, _, _) = run(&dir, &["d", "-psecret", "arc.rar", "g.txt"]);
    assert_eq!(code, Some(4), "the archive was left unlocked");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Today: with the right password the archive opens, and the library's
/// edit refuses it by name; the archive is left byte for byte as it was.
#[test]
fn the_right_password_reaches_the_archive_and_the_refusal_changes_nothing() {
    let dir = encrypted("refused");
    let before = std::fs::read(dir.join("arc.rar")).unwrap();
    for args in [
        &["d", "-psecret", "arc.rar", "g.txt"][..],
        &["rn", "-psecret", "arc.rar", "f.txt", "z.txt"],
        &["k", "-psecret", "arc.rar"],
    ] {
        let (code, stdout, stderr) = run(&dir, args);
        assert_ne!(code, Some(0), "{args:?}: {stdout}{stderr}");
        assert_ne!(
            code,
            Some(11),
            "{args:?}: the password was refused: {stderr}"
        );
        assert!(stderr.contains("encrypted"), "{args:?}: {stderr}");
        assert!(
            std::fs::read(dir.join("arc.rar")).unwrap() == before,
            "{args:?} changed the archive"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `s-` opens the archive with the run's password too: over an archive
/// with encrypted headers and no module, it says so, exit 0, as it does
/// for an archive in the clear. It used to answer `Cannot open`.
#[test]
fn strip_sfx_opens_with_the_password() {
    let dir = encrypted("sfx");
    let (code, stdout, stderr) = run(&dir, &["s-", "-psecret", "arc.rar"]);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("arc.rar is not SFX archive"),
        "{stdout}{stderr}"
    );
}
